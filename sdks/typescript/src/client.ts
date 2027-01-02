import { errorFromResponse, extractErrorInfo, RSandboxError } from "./errors.js";
import { LeaseTicketCache } from "./lease.js";
import { parseNdjsonStream } from "./stream.js";
import type {
  ActiveExecInfo, CreateSandboxOptions, ExecOptions, ExecResponse, ExecStreamEvent,
  ForkSandboxOptions, FsGlobResponse, FsGrepResponse, FsListEntry, FsPatchOptions,
  FsPatchResponse, FsReadResponse, KeychainGetOptions, KeychainSetInput, LeaseTicket, SandboxInstance, SandboxTypePreset,
  ServiceInfo, ServiceLogsResponse, SessionExecResponse, SessionInfo, SessionKind, SessionStreamEvent,
} from "./types.js";

export interface RSandboxClientOptions {
  baseUrl?: string; apiToken?: string; directWorker?: boolean; ticketTtlSecs?: number;
  timeoutMs?: number; fetch?: typeof globalThis.fetch;
}

const enc = encodeURIComponent;
const PRE_CONNECT_CODES = new Set(["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "ENETUNREACH", "EHOSTUNREACH", "UND_ERR_CONNECT_TIMEOUT"]);
const MINT_FAIL_BACKOFF_MS = 3_000;
const FORBIDDEN_SEG_RE = /[/\\?#%\x00-\x1f\x7f]/;
const KEYCHAIN_SEG_RE = /^[A-Za-z0-9._:-]+$/;

export function validatePathSegment(value: string, label = "path segment"): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new RSandboxError(`Invalid ${label}: must be a non-empty string`, { statusCode: 400, code: "INVALID_ARGUMENT" });
  }
  if (value === "." || value === "..") {
    throw new RSandboxError(`Invalid ${label} '${value}': dot path segments are not allowed`, { statusCode: 400, code: "INVALID_ARGUMENT" });
  }
  if (FORBIDDEN_SEG_RE.test(value)) {
    throw new RSandboxError(`Invalid ${label} '${value}': contains forbidden path or control character`, { statusCode: 400, code: "INVALID_ARGUMENT" });
  }
  return value;
}

const encSeg = (value: string, label: string): string => enc(validatePathSegment(value, label));

export function validateKeychainKey(key: string): string {
  if (typeof key !== "string") {
    throw new RSandboxError("Invalid keychain key: must be a string", { statusCode: 400, code: "INVALID_ARGUMENT" });
  }
  if (key !== key.trim()) {
    throw new RSandboxError(`Invalid keychain key '${key}': leading or trailing whitespace is not allowed`, { statusCode: 400, code: "INVALID_ARGUMENT" });
  }
  if (key.length > 256) {
    throw new RSandboxError("Invalid keychain key: exceeds maximum length", { statusCode: 400, code: "INVALID_ARGUMENT" });
  }
  const norm = key.replace(/^\/+/, "");
  if (!norm || norm.length > 128) {
    throw new RSandboxError("Invalid keychain key: must be 1..=128 characters", { statusCode: 400, code: "INVALID_ARGUMENT" });
  }
  if (norm.includes("..") || norm.endsWith("/")) {
    throw new RSandboxError(`Invalid keychain key '${key}': cannot contain '..' or trailing '/'`, { statusCode: 400, code: "INVALID_ARGUMENT" });
  }
  const segs = norm.split("/");
  for (const seg of segs) {
    if (!seg || seg === "." || seg === "..") {
      throw new RSandboxError(`Invalid keychain key '${key}': empty or dot segments are not allowed`, { statusCode: 400, code: "INVALID_ARGUMENT" });
    }
    if (!KEYCHAIN_SEG_RE.test(seg)) {
      throw new RSandboxError(`Invalid keychain key '${key}': only ASCII alphanumeric and . _ - / : are allowed`, { statusCode: 400, code: "INVALID_ARGUMENT" });
    }
  }
  return norm;
}

function validateKeychainKeys(keys?: string[]): string[] | undefined {
  if (keys === undefined) return undefined;
  return keys.map(validateKeychainKey);
}

type NodeBuffer = {
  from(data: Uint8Array): { toString(encoding: "base64"): string };
  from(data: string, encoding: "base64"): Uint8Array;
};

const nodeBuffer = (): NodeBuffer | undefined => {
  const b = (globalThis as unknown as { Buffer?: NodeBuffer }).Buffer;
  return b && typeof b.from === "function" ? b : undefined;
};

function encodeBase64(bytes: Uint8Array): string {
  const buf = nodeBuffer();
  if (buf) return buf.from(bytes).toString("base64");
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += 0x8000) parts.push(String.fromCharCode(...bytes.subarray(i, Math.min(i + 0x8000, bytes.length))));
  return btoa(parts.join(""));
}

export function decodeBase64(b64: string): Uint8Array {
  const buf = nodeBuffer();
  if (buf) {
    const raw = buf.from(b64, "base64");
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  }
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

const compact = (obj: Record<string, unknown>): Record<string, unknown> =>
  Object.fromEntries(Object.entries(obj).filter(([, v]) => v !== undefined));

function tryParseJson(text: string): unknown {
  if (!text) return undefined;
  try { return JSON.parse(text); } catch { return undefined; }
}

function isPreConnectError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const e = err as { code?: unknown; cause?: { code?: unknown; errors?: unknown[] } };
  const code = typeof e.cause?.code === "string" ? e.cause.code : typeof e.code === "string" ? e.code : undefined;
  if (code !== undefined) return PRE_CONNECT_CODES.has(code);
  const agg = e.cause?.errors;
  return Array.isArray(agg) && agg.length > 0 && agg.every((sub) => isPreConnectError(sub));
}

function assertNoRedirect(resp: Response): void {
  if (resp.type === "opaqueredirect" || (resp.status >= 300 && resp.status < 400)) {
    throw new RSandboxError(
      `Unexpected HTTP redirect (${resp.status || "opaque"}) refused to prevent credential leakage`,
      { statusCode: resp.status || 302, code: "REDIRECT_REFUSED" },
    );
  }
}

function shouldFallbackDirect(status: number, payload: unknown, idempotent: boolean, headers?: Headers): boolean {
  const fbHdr = headers?.get("x-rsandbox-fallback-safe")?.trim().toLowerCase();
  if (fbHdr) return fbHdr === "pre-exec";
  if (status === 401) return true;
  if (status === 503) return idempotent;
  const { code, message = "" } = extractErrorInfo(payload);
  const msg = message.toLowerCase();
  if (status === 403) {
    if (msg.includes("lease ticket is scoped to node") || msg.includes("ticket is scoped to node")) return true;
    if (code === "CONTROLLER_REQUIRED" || code === "VAULT_CONTROLLER_REQUIRED" || msg.includes("requires the controller api")) return true;
    return false;
  }
  if (status === 404) return msg.includes("not loaded") || msg.includes("not found on worker") || msg.includes("slot not found");
  if (status === 409) {
    if (idempotent) {
      return code === "LEASE_FENCED" || code === "WORKER_UNAVAILABLE" || msg.includes("shutting down") || msg.includes("closing");
    }
    if (code !== "LEASE_FENCED") return false;
    if (msg.includes("self-fenced") || msg.includes("while spawning") || msg.includes("during checkpoint") || msg.includes("shutting down") || msg.includes("closing")) {
      return false;
    }
    return msg.includes("lease epoch mismatch") || msg.includes("rsandbox_id mismatch") || msg.includes("slot was replaced while awaiting op_lock");
  }
  if (status === 502) return idempotent && code !== "OUTCOME_UNKNOWN";
  return false;
}

function unwrapList<T>(payload: unknown, key: string): T[] {
  if (Array.isArray(payload)) return payload as T[];
  const val = payload && typeof payload === "object" ? (payload as Record<string, unknown>)[key] : undefined;
  if (Array.isArray(val)) return val as T[];
  throw new RSandboxError(`Unexpected response shape while decoding '${key}' list`);
}

function createRequestSignal(userSignal?: AbortSignal, timeoutMs?: number): { signal?: AbortSignal; cleanup: () => void } {
  const noop = () => {};
  if (!timeoutMs || timeoutMs <= 0) return { signal: userSignal, cleanup: noop };
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    if (!userSignal) return { signal: AbortSignal.timeout(timeoutMs), cleanup: noop };
    if (typeof AbortSignal.any === "function") {
      return { signal: AbortSignal.any([userSignal, AbortSignal.timeout(timeoutMs)]), cleanup: noop };
    }
  }
  const ac = new AbortController();
  if (userSignal?.aborted) {
    ac.abort(userSignal.reason);
    return { signal: ac.signal, cleanup: noop };
  }
  const onAbort = () => ac.abort(userSignal?.reason);
  userSignal?.addEventListener("abort", onAbort, { once: true });
  const tid = setTimeout(() => ac.abort(new DOMException(`Request timed out after ${timeoutMs}ms`, "TimeoutError")), timeoutMs);
  return {
    signal: ac.signal,
    cleanup: () => {
      clearTimeout(tid);
      userSignal?.removeEventListener("abort", onAbort);
    },
  };
}

export const encodeKeychainPath = (key: string): string => validateKeychainKey(key).split("/").map(enc).join("/");
const sbxPath = (id: string, sub = ""): string => (sub ? `/v1/sandboxes/${encSeg(id, "sandbox_id")}/${sub}` : `/v1/sandboxes/${encSeg(id, "sandbox_id")}`);

export class RSandboxClient {
  readonly baseUrl: string;
  readonly apiToken?: string;
  readonly directWorker: boolean;
  readonly ticketTtlSecs: number;
  readonly timeoutMs?: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly leases = new LeaseTicketCache();

  constructor(opts: RSandboxClientOptions = {}) {
    this.baseUrl = (opts.baseUrl ?? "http://127.0.0.1:8080").replace(/\/+$/, "");
    this.apiToken = opts.apiToken;
    this.directWorker = opts.directWorker ?? true;
    this.ticketTtlSecs = Math.max(15, Math.min(600, opts.ticketTtlSecs ?? 60));
    this.timeoutMs = opts.timeoutMs;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
  }

  private authHeaders(extra?: Record<string, string>): Record<string, string> {
    return { Accept: "application/json", ...(this.apiToken ? { Authorization: `Bearer ${this.apiToken}` } : {}), ...extra };
  }

  private effectiveTimeoutMs(opTimeoutMs?: number): number | undefined {
    if (opTimeoutMs !== undefined && opTimeoutMs > 0) {
      const needed = opTimeoutMs + 15_000;
      return this.timeoutMs ? Math.max(this.timeoutMs, needed) : needed;
    }
    return this.timeoutMs;
  }

  private async decodeJson<T>(resp: Response): Promise<T> {
    const text = await resp.text();
    const payload = tryParseJson(text);
    if (!resp.ok) throw errorFromResponse(resp.status, text, payload);
    return payload as T;
  }

  private async ctrlRequest<T>(method: string, path: string, opts?: { body?: unknown; headers?: Record<string, string>; signal?: AbortSignal; timeoutMs?: number }): Promise<T> {
    const headers = this.authHeaders(opts?.headers);
    const body = opts?.body !== undefined ? ((headers["Content-Type"] = "application/json"), JSON.stringify(opts.body)) : undefined;
    const { signal, cleanup } = createRequestSignal(opts?.signal, opts?.timeoutMs ?? this.timeoutMs);
    try {
      const resp = await this.fetchImpl(`${this.baseUrl}${path}`, { method, headers, body, signal, redirect: "manual" });
      assertNoRedirect(resp);
      return await this.decodeJson<T>(resp);
    } finally {
      cleanup();
    }
  }

  private getOrMintTicket(sandboxId: string, signal?: AbortSignal): Promise<LeaseTicket | undefined> {
    validatePathSegment(sandboxId, "sandbox_id");
    const mintTimeoutMs = Math.min(this.timeoutMs ?? 15_000, 15_000);
    return this.leases.getOrMint(
      sandboxId,
      async () => {
        try {
          return await this.ctrlRequest<LeaseTicket>("POST", sbxPath(sandboxId, "lease-ticket"), {
            body: { ttl_secs: this.ticketTtlSecs },
            timeoutMs: mintTimeoutMs,
          });
        } catch (err) {
          if (err instanceof RSandboxError && (err.statusCode === 400 || err.statusCode === 409)) {
            this.leases.markUnreachable(sandboxId, undefined, MINT_FAIL_BACKOFF_MS);
          }
          return undefined;
        }
      },
      signal,
    );
  }

  private async tryDirectFetch(
    sandboxId: string,
    method: string,
    suffix: string,
    opts: { accept: string; body?: unknown; idempotent: boolean; signal?: AbortSignal; timeoutMs?: number; vaultSensitive?: boolean }
  ): Promise<{ resp: Response; signal?: AbortSignal; cleanup: () => void } | undefined> {
    validatePathSegment(sandboxId, "sandbox_id");
    if (!this.directWorker) return undefined;
    const ticket = await this.getOrMintTicket(sandboxId, opts.signal);
    if (!ticket) return undefined;
    if (opts.vaultSensitive && ticket.has_vault_keychain) return undefined;
    const url = `${ticket.worker_direct_url}/worker/v1/sandboxes/${encSeg(ticket.sandbox_id, "sandbox_id")}/${suffix}`;
    const headers: Record<string, string> = { Accept: opts.accept, "X-Lease-Ticket": ticket.ticket };
    const body = opts.body !== undefined ? ((headers["Content-Type"] = "application/json"), JSON.stringify(opts.body)) : undefined;
    const { signal, cleanup } = createRequestSignal(opts.signal, opts.timeoutMs);
    try {
      const resp = await this.fetchImpl(url, { method, headers, body, signal, redirect: "manual" });
      assertNoRedirect(resp);
      if (resp.ok) return { resp, signal, cleanup };
      const text = await resp.text();
      cleanup();
      const payload = tryParseJson(text);
      if (shouldFallbackDirect(resp.status, payload, opts.idempotent, resp.headers)) { this.leases.invalidate(sandboxId, ticket.ticket); return undefined; }
      throw errorFromResponse(resp.status, text, payload);
    } catch (err) {
      cleanup();
      if (err instanceof RSandboxError || opts.signal?.aborted) throw err;
      if (isPreConnectError(err) || (opts.idempotent && err instanceof TypeError)) { this.leases.markUnreachable(sandboxId, ticket.ticket); return undefined; }
      this.leases.invalidate(sandboxId, ticket.ticket);
      throw err;
    }
  }

  private async dataRequest<T>(
    sandboxId: string,
    method: string,
    subpath: string,
    opts?: { body?: unknown; query?: string; idempotent?: boolean; signal?: AbortSignal; timeoutMs?: number; vaultSensitive?: boolean }
  ): Promise<T> {
    validatePathSegment(sandboxId, "sandbox_id");
    const clean = subpath.replace(/^\/+/, "");
    const suffix = opts?.query ? `${clean}?${opts.query}` : clean;
    const timeoutMs = opts?.timeoutMs ?? this.timeoutMs;
    const direct = await this.tryDirectFetch(sandboxId, method, suffix, {
      accept: "application/json", body: opts?.body, idempotent: opts?.idempotent ?? true, signal: opts?.signal, timeoutMs, vaultSensitive: opts?.vaultSensitive,
    });
    if (direct) {
      try {
        return await this.decodeJson<T>(direct.resp);
      } finally {
        direct.cleanup();
      }
    }
    return this.ctrlRequest<T>(method, sbxPath(sandboxId, suffix), { body: opts?.body, signal: opts?.signal, timeoutMs });
  }

  private dataPost<T>(sandboxId: string, subpath: string, body: unknown, idempotent = true, extra?: { signal?: AbortSignal; timeoutMs?: number; vaultSensitive?: boolean }): Promise<T> {
    return this.dataRequest<T>(sandboxId, "POST", subpath, { body, idempotent, ...extra });
  }

  private async *dataStream<T>(sandboxId: string, subpath: string, body: unknown, signal?: AbortSignal, timeoutMs?: number, vaultSensitive = false): AsyncGenerator<T, void, unknown> {
    validatePathSegment(sandboxId, "sandbox_id");
    const clean = subpath.replace(/^\/+/, "");
    const effTimeout = timeoutMs ?? this.timeoutMs;
    const direct = await this.tryDirectFetch(sandboxId, "POST", clean, {
      accept: "application/x-ndjson", body, idempotent: false, signal, timeoutMs: effTimeout, vaultSensitive,
    });
    if (direct) {
      try {
        yield* parseNdjsonStream<T>(direct.resp.body, direct.signal);
      } finally {
        direct.cleanup();
      }
      return;
    }
    const { signal: reqSignal, cleanup } = createRequestSignal(signal, effTimeout);
    try {
      const resp = await this.fetchImpl(`${this.baseUrl}${sbxPath(sandboxId, clean)}`, {
        method: "POST",
        headers: this.authHeaders({ Accept: "application/x-ndjson", "Content-Type": "application/json" }),
        body: JSON.stringify(body),
        signal: reqSignal,
        redirect: "manual",
      });
      assertNoRedirect(resp);
      if (!resp.ok) await this.decodeJson(resp);
      yield* parseNdjsonStream<T>(resp.body, reqSignal);
    } finally {
      cleanup();
    }
  }

  private async *abortableStream<T extends { event: string }, S>(
    stream: AsyncGenerator<T, void, unknown>,
    signal: AbortSignal | undefined,
    extractToken: (ev: T) => S | undefined,
    onCancel: (token: S) => Promise<unknown>
  ): AsyncGenerator<T, void, unknown> {
    let active: S | undefined;
    const cancel = () => {
      if (active === undefined) return;
      const tok = active;
      active = undefined;
      void onCancel(tok).catch(() => {});
    };
    signal?.addEventListener("abort", cancel, { once: true });
    try {
      for await (const ev of stream) {
        if (ev.event === "started") { active = extractToken(ev); if (signal?.aborted) cancel(); }
        else if (ev.event === "exit" || ev.event === "error") active = undefined;
        yield ev;
      }
    } finally {
      signal?.removeEventListener("abort", cancel);
    }
  }

  // ---------------- Cluster / Control Plane ----------------

  healthz(): Promise<{ ok: boolean }> { return this.ctrlRequest("GET", "/v1/healthz"); }
  readyz(): Promise<Record<string, unknown>> { return this.ctrlRequest("GET", "/v1/readyz"); }
  metrics(): Promise<Record<string, unknown>> { return this.ctrlRequest("GET", "/v1/metrics"); }
  listProfiles(): Promise<Array<Record<string, unknown>>> { return this.ctrlRequest("GET", "/v1/profiles"); }
  upsertProfile(profile: Record<string, unknown>): Promise<Record<string, unknown>> { return this.ctrlRequest("POST", "/v1/profiles", { body: profile }); }
  listTypes(): Promise<Array<Record<string, unknown>>> { return this.ctrlRequest("GET", "/v1/types"); }
  listTypePresets(profile?: string): Promise<SandboxTypePreset[]> { return this.ctrlRequest("GET", `/v1/types/presets${profile ? `?profile=${enc(profile)}` : ""}`); }
  upsertType(sandboxType: Record<string, unknown>): Promise<Record<string, unknown>> { return this.ctrlRequest("POST", "/v1/types", { body: sandboxType }); }
  listSandboxes(): Promise<SandboxInstance[]> { return this.ctrlRequest("GET", "/v1/sandboxes"); }
  async getSandbox(sandboxId: string): Promise<SandboxInstance> { return this.ctrlRequest("GET", sbxPath(sandboxId)); }

  async createSandbox(opts: CreateSandboxOptions = {}): Promise<Sandbox> {
    const { idempotencyKey, autoHibernate, autoDestroy, ...rest } = opts;
    const headers = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined;
    const info = await this.ctrlRequest<SandboxInstance>("POST", "/v1/sandboxes", { body: compact({ auto_start: true, require_linux_exec: false, ...rest }), headers });
    return new Sandbox(this, info, { autoHibernate, autoDestroy });
  }

  async sandbox(sandboxId: string, opts?: { autoHibernate?: boolean; autoDestroy?: boolean }): Promise<Sandbox> {
    return new Sandbox(this, await this.getSandbox(sandboxId), opts);
  }

  async startSandbox(sandboxId: string, opts?: { target_node?: string; require_linux_exec?: boolean }): Promise<SandboxInstance> {
    validatePathSegment(sandboxId, "sandbox_id");
    this.leases.invalidate(sandboxId);
    return this.ctrlRequest("POST", sbxPath(sandboxId, "start"), { body: compact({ target_node: opts?.target_node, require_linux_exec: opts?.require_linux_exec ?? false }) });
  }

  async shutdownSandbox(sandboxId: string, mode: "hibernate" | "stop" | "destroy" = "hibernate", graceMs = 5000, keepRemote = false): Promise<Record<string, unknown>> {
    validatePathSegment(sandboxId, "sandbox_id");
    this.leases.invalidate(sandboxId);
    return this.ctrlRequest("POST", sbxPath(sandboxId, "shutdown"), { body: { mode, grace_ms: graceMs, keep_remote: keepRemote } });
  }

  async deleteSandbox(sandboxId: string, keepRemote = false): Promise<Record<string, unknown>> {
    validatePathSegment(sandboxId, "sandbox_id");
    this.leases.invalidate(sandboxId);
    return this.ctrlRequest("DELETE", `${sbxPath(sandboxId)}${keepRemote ? "?keep_remote=true" : ""}`);
  }

  async forkSandbox(sandboxId: string, opts: ForkSandboxOptions = {}): Promise<Sandbox> {
    const { idempotencyKey, ...rest } = opts;
    const headers = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined;
    const child = await this.ctrlRequest<SandboxInstance>("POST", sbxPath(sandboxId, "fork"), { body: compact({ start: true, copy_keychain: false, require_linux_exec: false, ...rest }), headers });
    return new Sandbox(this, child);
  }

  async checkpointSandbox(sandboxId: string): Promise<Record<string, unknown>> { return this.ctrlRequest("POST", sbxPath(sandboxId, "checkpoint")); }
  async mintLeaseTicket(sandboxId: string, ttlSecs = 60): Promise<LeaseTicket> { return this.ctrlRequest("POST", sbxPath(sandboxId, "lease-ticket"), { body: { ttl_secs: ttlSecs } }); }

  // ---------------- Data Plane: Exec ----------------

  async exec(sandboxId: string, command: string[], opts: ExecOptions = {}): Promise<ExecResponse> {
    const { signal, keychain_keys, ...rest } = opts;
    return this.dataPost(
      sandboxId,
      "exec",
      compact({ command, workdir: "/workspace", env: {}, auto_wake: true, ...rest, keychain_keys: validateKeychainKeys(keychain_keys) }),
      false,
      { signal, timeoutMs: this.effectiveTimeoutMs(rest.timeout_ms), vaultSensitive: true },
    );
  }

  execStream(sandboxId: string, command: string[], opts: ExecOptions = {}): AsyncGenerator<ExecStreamEvent, void, unknown> {
    const { signal, keychain_keys, ...rest } = opts;
    const stream = this.dataStream<ExecStreamEvent>(
      sandboxId,
      "exec/stream",
      compact({ command, workdir: "/workspace", env: {}, auto_wake: true, ...rest, keychain_keys: validateKeychainKeys(keychain_keys) }),
      signal,
      this.effectiveTimeoutMs(rest.timeout_ms),
      true,
    );
    return this.abortableStream(stream, signal, (ev) => (ev.event === "started" ? ev.exec_id : undefined), (eid) => this.killExec(sandboxId, eid));
  }

  async listExecs(sandboxId: string): Promise<ActiveExecInfo[]> { return this.dataRequest(sandboxId, "GET", "execs"); }
  async killExec(sandboxId: string, execId: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "POST", `execs/${encSeg(execId, "exec_id")}/kill`); }

  // ---------------- Data Plane: Workspace FS ----------------

  async fsRead(sandboxId: string, path: string, maxBytes = 4 * 1024 * 1024): Promise<FsReadResponse> {
    const raw = await this.dataPost<FsReadResponse>(sandboxId, "fs/read", { path, max_bytes: maxBytes, auto_wake: true });
    return { ...raw, size_bytes: typeof raw.size_bytes === "number" ? raw.size_bytes : typeof raw.size === "number" ? raw.size : 0 };
  }

  async fsDownload(sandboxId: string, path: string, opts?: { auto_wake?: boolean; signal?: AbortSignal }): Promise<{ bytes: Uint8Array; path: string; size: number }> {
    validatePathSegment(sandboxId, "sandbox_id");
    const body = { path, auto_wake: opts?.auto_wake ?? true };
    const direct = await this.tryDirectFetch(sandboxId, "POST", "fs/download", {
      accept: "application/octet-stream", body, idempotent: true, signal: opts?.signal, timeoutMs: this.timeoutMs,
    });
    const finish = async (resp: Response, cleanup: () => void) => {
      try {
        const bytes = new Uint8Array(await resp.arrayBuffer());
        const resolvedPath = resp.headers.get("x-rsandbox-file-path") || path;
        const rawLen = resp.headers.get("content-length");
        const size = rawLen !== null && /^\d+$/.test(rawLen) ? Number(rawLen) : bytes.byteLength;
        return { bytes, path: resolvedPath, size };
      } finally {
        cleanup();
      }
    };
    if (direct) return finish(direct.resp, direct.cleanup);
    const { signal, cleanup } = createRequestSignal(opts?.signal, this.timeoutMs);
    let resp: Response;
    try {
      resp = await this.fetchImpl(`${this.baseUrl}${sbxPath(sandboxId, "fs/download")}`, {
        method: "POST",
        headers: this.authHeaders({ Accept: "application/octet-stream", "Content-Type": "application/json" }),
        body: JSON.stringify(body),
        signal,
        redirect: "manual",
      });
      assertNoRedirect(resp);
      if (!resp.ok) {
        await this.decodeJson(resp);
      }
    } catch (err) {
      cleanup();
      throw err;
    }
    return finish(resp, cleanup);
  }

  fsWrite(sandboxId: string, path: string, content: string, opts?: { encoding?: "utf-8" | "base64"; append?: boolean; create_new?: boolean }): Promise<Record<string, unknown>> {
    const createNew = Boolean(opts?.create_new);
    return this.dataPost(
      sandboxId,
      "fs/write",
      {
        path, content, encoding: opts?.encoding ?? "utf-8", append: opts?.append ?? false,
        ...(createNew ? { create_new: true } : {}), auto_wake: true,
      },
      !opts?.append && !createNew,
    );
  }

  fsWriteBytes(sandboxId: string, path: string, bytes: Uint8Array, opts?: { append?: boolean; create_new?: boolean }): Promise<Record<string, unknown>> {
    return this.fsWrite(sandboxId, path, encodeBase64(bytes), { encoding: "base64", append: opts?.append, create_new: opts?.create_new });
  }

  fsPatch(sandboxId: string, path: string, opts: FsPatchOptions): Promise<FsPatchResponse> {
    const modeFields = opts.diff !== undefined ? { mode: "unified_diff", diff: opts.diff } : opts.edits !== undefined ? { mode: "search_replace", edits: opts.edits } : undefined;
    if (!modeFields) throw new RSandboxError("fsPatch requires either 'edits' or 'diff'");
    return this.dataPost(sandboxId, "fs/patch", { path, dry_run: opts.dry_run ?? false, auto_wake: opts.auto_wake ?? true, ...modeFields }, opts.dry_run ?? false);
  }

  fsGlob(sandboxId: string, pattern: string, opts?: { base_path?: string; include_dirs?: boolean; max_results?: number }): Promise<FsGlobResponse> {
    return this.dataPost(sandboxId, "fs/glob", compact({ pattern, base_path: opts?.base_path, include_dirs: opts?.include_dirs ?? false, max_results: opts?.max_results ?? 500, auto_wake: true }));
  }

  fsGrep(sandboxId: string, pattern: string, opts?: { fixed_strings?: boolean; case_insensitive?: boolean; base_path?: string; glob?: string; context_before?: number; context_after?: number; max_matches?: number }): Promise<FsGrepResponse> {
    return this.dataPost(sandboxId, "fs/grep", compact({
      pattern, fixed_strings: opts?.fixed_strings ?? false, case_insensitive: opts?.case_insensitive ?? false,
      base_path: opts?.base_path, glob: opts?.glob, context_before: opts?.context_before ?? 0,
      context_after: opts?.context_after ?? 0, max_matches: opts?.max_matches ?? 100, auto_wake: true,
    }));
  }

  fsList(sandboxId: string, path = "/workspace"): Promise<FsListEntry[]> { return this.dataPost(sandboxId, "fs/list", { path, auto_wake: true }); }
  fsMkdir(sandboxId: string, path: string): Promise<Record<string, unknown>> { return this.dataPost(sandboxId, "fs/mkdir", { path, auto_wake: true }); }
  fsDelete(sandboxId: string, path: string, recursive = false): Promise<Record<string, unknown>> { return this.dataPost(sandboxId, "fs/delete", { path, recursive, auto_wake: true }, false); }

  // ---------------- Data Plane: Built-in SQLite ----------------

  dbQuery(sandboxId: string, sql: string, opts?: { params?: unknown; db_path?: string; max_rows?: number; timeout_ms?: number }): Promise<Record<string, unknown>> {
    return this.dataPost(sandboxId, "db/query", compact({ db_path: opts?.db_path ?? "/workspace/data.db", sql, params: opts?.params ?? null, max_rows: opts?.max_rows ?? 500, timeout_ms: opts?.timeout_ms, auto_wake: true }), true, { timeoutMs: this.effectiveTimeoutMs(opts?.timeout_ms) });
  }

  dbExec(sandboxId: string, sql?: string, opts?: { params?: unknown; statements?: Array<Record<string, unknown>>; db_path?: string; timeout_ms?: number }): Promise<Record<string, unknown>> {
    return this.dataPost(sandboxId, "db/exec", compact({ db_path: opts?.db_path ?? "/workspace/data.db", sql: sql ?? null, params: opts?.params ?? null, statements: opts?.statements ?? [], timeout_ms: opts?.timeout_ms, auto_wake: true }), false, { timeoutMs: this.effectiveTimeoutMs(opts?.timeout_ms) });
  }

  dbSchema(sandboxId: string, dbPath = "/workspace/data.db"): Promise<Record<string, unknown>> { return this.dataPost(sandboxId, "db/schema", { db_path: dbPath, auto_wake: true }); }

  // ---------------- Data Plane: Persistent Sessions ----------------

  async sessionCreate(sandboxId: string, opts?: { kind?: SessionKind; workdir?: string; env?: Record<string, string>; keychain_keys?: string[]; idle_timeout_secs?: number }): Promise<SessionInfo> {
    return this.dataPost(
      sandboxId,
      "sessions",
      compact({
        kind: opts?.kind ?? "shell", workdir: opts?.workdir ?? "/workspace", env: opts?.env ?? {},
        keychain_keys: validateKeychainKeys(opts?.keychain_keys), idle_timeout_secs: opts?.idle_timeout_secs, auto_wake: true,
      }),
      false,
      { vaultSensitive: true },
    );
  }

  async sessionList(sandboxId: string): Promise<SessionInfo[]> { return unwrapList<SessionInfo>(await this.dataRequest<unknown>(sandboxId, "GET", "sessions"), "sessions"); }

  async sessionExec(sandboxId: string, sessionId: string, code: string, opts?: { timeout_ms?: number; max_output_bytes?: number; auto_attach_images?: boolean; signal?: AbortSignal }): Promise<SessionExecResponse> {
    return this.dataPost(sandboxId, `sessions/${encSeg(sessionId, "session_id")}/exec`, compact({ code, timeout_ms: opts?.timeout_ms, max_output_bytes: opts?.max_output_bytes, auto_attach_images: opts?.auto_attach_images ?? false, auto_wake: true }), false, { signal: opts?.signal, timeoutMs: this.effectiveTimeoutMs(opts?.timeout_ms) });
  }

  sessionExecStream(sandboxId: string, sessionId: string, code: string, opts?: { timeout_ms?: number; max_output_bytes?: number; auto_attach_images?: boolean; signal?: AbortSignal }): AsyncGenerator<SessionStreamEvent, void, unknown> {
    const stream = this.dataStream<SessionStreamEvent>(sandboxId, `sessions/${encSeg(sessionId, "session_id")}/exec/stream`, compact({ code, timeout_ms: opts?.timeout_ms, max_output_bytes: opts?.max_output_bytes, auto_attach_images: opts?.auto_attach_images ?? false, auto_wake: true }), opts?.signal, this.effectiveTimeoutMs(opts?.timeout_ms));
    return this.abortableStream(stream, opts?.signal, () => true, () => this.sessionInterrupt(sandboxId, sessionId));
  }

  async sessionInterrupt(sandboxId: string, sessionId: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "POST", `sessions/${encSeg(sessionId, "session_id")}/interrupt`); }
  async sessionClose(sandboxId: string, sessionId: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "DELETE", `sessions/${encSeg(sessionId, "session_id")}`); }

  // ---------------- Data Plane: Managed Background Services ----------------

  async serviceStart(sandboxId: string, name: string, command: string[], opts?: { workdir?: string; env?: Record<string, string>; keychain_keys?: string[]; ready_regex?: string; wait_ready_ms?: number }): Promise<ServiceInfo> {
    validatePathSegment(name, "service_name");
    return this.dataPost(
      sandboxId,
      "services",
      compact({
        name, command, workdir: opts?.workdir ?? "/workspace", env: opts?.env ?? {},
        keychain_keys: validateKeychainKeys(opts?.keychain_keys), ready_regex: opts?.ready_regex,
        wait_ready_ms: opts?.wait_ready_ms, auto_wake: true,
      }),
      false,
      { timeoutMs: this.effectiveTimeoutMs(opts?.wait_ready_ms), vaultSensitive: true },
    );
  }

  async serviceList(sandboxId: string): Promise<ServiceInfo[]> { return unwrapList<ServiceInfo>(await this.dataRequest<unknown>(sandboxId, "GET", "services"), "services"); }

  async serviceLogs(sandboxId: string, name: string, opts?: { tail?: number; since_seq?: number }): Promise<ServiceLogsResponse> {
    const params = new URLSearchParams({ auto_wake: "true" });
    if (opts?.tail !== undefined) params.set("tail", String(opts.tail));
    if (opts?.since_seq !== undefined) params.set("since_seq", String(opts.since_seq));
    return this.dataRequest(sandboxId, "GET", `services/${encSeg(name, "service_name")}/logs`, { query: params.toString() });
  }

  async serviceStop(sandboxId: string, name: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "DELETE", `services/${encSeg(name, "service_name")}`); }

  // ---------------- Snapshots & Keychain ----------------

  async snapshotList(sandboxId: string): Promise<Record<string, unknown>> { return this.ctrlRequest("GET", sbxPath(sandboxId, "snapshots")); }
  async snapshotCreate(sandboxId: string, name: string, autoWake = true): Promise<Record<string, unknown>> {
    validatePathSegment(name, "snapshot_name");
    return this.ctrlRequest("POST", sbxPath(sandboxId, "snapshots"), { body: { name, auto_wake: autoWake } });
  }
  async snapshotRestore(sandboxId: string, name: string, autoWake = true): Promise<Record<string, unknown>> { return this.ctrlRequest("POST", sbxPath(sandboxId, `snapshots/${encSeg(name, "snapshot_name")}/restore?auto_wake=${autoWake}`)); }
  async snapshotDelete(sandboxId: string, name: string): Promise<Record<string, unknown>> { return this.ctrlRequest("DELETE", sbxPath(sandboxId, `snapshots/${encSeg(name, "snapshot_name")}`)); }
  async keychainList(sandboxId: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "GET", "keychain"); }
  async keychainGet(sandboxId: string, key: string, opts?: KeychainGetOptions): Promise<Record<string, unknown>> {
    const sub = `keychain/${encodeKeychainPath(key)}`;
    if (opts?.raw_ref) return this.ctrlRequest("GET", sbxPath(sandboxId, `${sub}?raw_ref=true`));
    const res = await this.dataRequest<Record<string, unknown>>(sandboxId, "GET", sub);
    if (res && res.source === "vault" && !res.value) return this.ctrlRequest("GET", sbxPath(sandboxId, sub));
    return res;
  }
  async keychainSet(sandboxId: string, key: string, valueOrInput: KeychainSetInput): Promise<Record<string, unknown>> {
    const sub = `keychain/${encodeKeychainPath(key)}`;
    if (typeof valueOrInput === "string") return this.dataRequest(sandboxId, "PUT", sub, { body: { value: valueOrInput } });
    const hasVal = valueOrInput.value !== undefined;
    const hasRef = valueOrInput.vault_ref !== undefined;
    if (hasVal === hasRef) throw new RSandboxError("keychainSet requires exactly one of value or vault_ref", { statusCode: 400, code: "INVALID_ARGUMENT" });
    if (hasRef) {
      const res = await this.ctrlRequest<Record<string, unknown>>("PUT", sbxPath(sandboxId, sub), { body: { vault_ref: valueOrInput.vault_ref } });
      this.leases.invalidate(sandboxId);
      return res;
    }
    return this.dataRequest(sandboxId, "PUT", sub, { body: { value: valueOrInput.value } });
  }
  async keychainDelete(sandboxId: string, key: string): Promise<Record<string, unknown>> {
    const sub = `keychain/${encodeKeychainPath(key)}`;
    const hadVaultBefore = Boolean(this.leases.get(sandboxId)?.has_vault_keychain);
    const res = await this.dataRequest<Record<string, unknown>>(sandboxId, "DELETE", sub, { vaultSensitive: true });
    if (hadVaultBefore || this.leases.get(sandboxId)?.has_vault_keychain) {
      this.leases.invalidate(sandboxId);
    }
    return res;
  }
}

export class Sandbox {
  readonly id: string;
  info: SandboxInstance;
  private readonly autoHibernate: boolean;
  private readonly autoDestroy: boolean;

  constructor(private readonly client: RSandboxClient, info: SandboxInstance, opts?: { autoHibernate?: boolean; autoDestroy?: boolean }) {
    this.info = info;
    this.id = info.id;
    this.autoHibernate = opts?.autoHibernate ?? false;
    this.autoDestroy = opts?.autoDestroy ?? false;
  }

  private bind<K extends keyof RSandboxClient>(
    fn: K
  ): RSandboxClient[K] extends (sandboxId: string, ...args: infer A) => infer R ? (...args: A) => R : never {
    return ((...args: unknown[]) => (this.client[fn] as (...a: unknown[]) => unknown)(this.id, ...args)) as never;
  }

  async refresh(): Promise<SandboxInstance> { return (this.info = await this.client.getSandbox(this.id)); }

  readonly fs = {
    read: this.bind("fsRead"),
    download: this.bind("fsDownload"),
    readBytes: async (path: string, maxBytes?: number): Promise<Uint8Array> => {
      const r = await this.client.fsRead(this.id, path, maxBytes);
      return r.encoding === "base64" ? decodeBase64(r.content) : new TextEncoder().encode(r.content);
    },
    write: this.bind("fsWrite"), writeBytes: this.bind("fsWriteBytes"), patch: this.bind("fsPatch"),
    glob: this.bind("fsGlob"), grep: this.bind("fsGrep"), list: this.bind("fsList"),
    mkdir: this.bind("fsMkdir"), delete: this.bind("fsDelete"),
  };

  readonly db = { query: this.bind("dbQuery"), exec: this.bind("dbExec"), schema: this.bind("dbSchema") };
  readonly sessions = { create: this.bind("sessionCreate"), list: this.bind("sessionList"), exec: this.bind("sessionExec"), execStream: this.bind("sessionExecStream"), interrupt: this.bind("sessionInterrupt"), close: this.bind("sessionClose") };
  readonly services = { start: this.bind("serviceStart"), list: this.bind("serviceList"), logs: this.bind("serviceLogs"), stop: this.bind("serviceStop") };
  readonly snapshots = { list: this.bind("snapshotList"), create: this.bind("snapshotCreate"), restore: this.bind("snapshotRestore"), delete: this.bind("snapshotDelete") };
  readonly keychain = { list: this.bind("keychainList"), get: this.bind("keychainGet"), set: this.bind("keychainSet"), delete: this.bind("keychainDelete") };

  exec(command: string[], opts?: ExecOptions): Promise<ExecResponse> { return this.client.exec(this.id, command, opts); }
  execStream(command: string[], opts?: ExecOptions): AsyncGenerator<ExecStreamEvent, void, unknown> { return this.client.execStream(this.id, command, opts); }
  listExecs(): Promise<ActiveExecInfo[]> { return this.client.listExecs(this.id); }
  killExec(execId: string): Promise<Record<string, unknown>> { return this.client.killExec(this.id, execId); }
  fork(opts?: ForkSandboxOptions): Promise<Sandbox> { return this.client.forkSandbox(this.id, opts); }
  checkpoint(): Promise<Record<string, unknown>> { return this.client.checkpointSandbox(this.id); }
  hibernate(): Promise<Record<string, unknown>> { return this.client.shutdownSandbox(this.id, "hibernate"); }
  stop(): Promise<Record<string, unknown>> { return this.client.shutdownSandbox(this.id, "stop"); }
  destroy(keepRemote = false): Promise<Record<string, unknown>> { return this.client.deleteSandbox(this.id, keepRemote); }

  async [Symbol.asyncDispose](): Promise<void> {
    if (this.autoDestroy) await this.destroy().catch(() => {});
    else if (this.autoHibernate) await this.hibernate().catch(() => {});
  }
}
