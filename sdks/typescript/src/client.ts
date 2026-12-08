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

function shouldFallbackDirect(status: number, payload: unknown, idempotent: boolean): boolean {
  if (status === 401 || status === 503) return true;
  const { code, message = "" } = extractErrorInfo(payload);
  const msg = message.toLowerCase();
  if (status === 403) return msg.includes("lease ticket is scoped") || msg.includes("ticket is scoped");
  if (status === 404) return msg.includes("not loaded") || msg.includes("not found on worker") || msg.includes("slot not found");
  if (status === 409) return code === "LEASE_FENCED" || code === "WORKER_UNAVAILABLE" || msg.includes("shutting down") || msg.includes("closing");
  if (status === 502) return idempotent && code !== "OUTCOME_UNKNOWN";
  return false;
}

function unwrapList<T>(payload: unknown, key: string): T[] {
  if (Array.isArray(payload)) return payload as T[];
  const val = payload && typeof payload === "object" ? (payload as Record<string, unknown>)[key] : undefined;
  if (Array.isArray(val)) return val as T[];
  throw new RSandboxError(`Unexpected response shape while decoding '${key}' list`);
}

function composeSignal(userSignal?: AbortSignal, timeoutMs?: number): AbortSignal | undefined {
  if (!timeoutMs || timeoutMs <= 0 || typeof AbortSignal === "undefined" || typeof AbortSignal.timeout !== "function") return userSignal;
  const tSignal = AbortSignal.timeout(timeoutMs);
  if (!userSignal) return tSignal;
  return typeof AbortSignal.any === "function" ? AbortSignal.any([userSignal, tSignal]) : userSignal;
}

const encodeKeychainPath = (key: string): string => key.replace(/^\/+/, "").split("/").map(enc).join("/");
const sbxPath = (id: string, sub = ""): string => (sub ? `/v1/sandboxes/${enc(id)}/${sub}` : `/v1/sandboxes/${enc(id)}`);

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
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, { method, headers, body, signal: composeSignal(opts?.signal, opts?.timeoutMs ?? this.timeoutMs) });
    return this.decodeJson<T>(resp);
  }

  private getOrMintTicket(sandboxId: string, signal?: AbortSignal): Promise<LeaseTicket | undefined> {
    return this.leases.getOrMint(sandboxId, () =>
      this.ctrlRequest<LeaseTicket>("POST", sbxPath(sandboxId, "lease-ticket"), { body: { ttl_secs: this.ticketTtlSecs }, signal })
    );
  }

  private async tryDirectFetch(
    sandboxId: string,
    method: string,
    suffix: string,
    opts: { accept: string; body?: unknown; idempotent: boolean; signal?: AbortSignal; timeoutMs?: number }
  ): Promise<Response | undefined> {
    if (!this.directWorker) return undefined;
    const ticket = await this.getOrMintTicket(sandboxId, opts.signal);
    if (!ticket) return undefined;
    const url = `${ticket.worker_direct_url}/worker/v1/sandboxes/${enc(ticket.sandbox_id)}/${suffix}`;
    const headers: Record<string, string> = { Accept: opts.accept, "X-Lease-Ticket": ticket.ticket };
    const body = opts.body !== undefined ? ((headers["Content-Type"] = "application/json"), JSON.stringify(opts.body)) : undefined;
    try {
      const resp = await this.fetchImpl(url, { method, headers, body, signal: composeSignal(opts.signal, opts.timeoutMs) });
      if (resp.ok) return resp;
      const text = await resp.text();
      const payload = tryParseJson(text);
      if (shouldFallbackDirect(resp.status, payload, opts.idempotent)) { this.leases.invalidate(sandboxId, ticket.ticket); return undefined; }
      throw errorFromResponse(resp.status, text, payload);
    } catch (err) {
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
    opts?: { body?: unknown; query?: string; idempotent?: boolean; signal?: AbortSignal; timeoutMs?: number }
  ): Promise<T> {
    const clean = subpath.replace(/^\/+/, "");
    const suffix = opts?.query ? `${clean}?${opts.query}` : clean;
    const timeoutMs = opts?.timeoutMs ?? this.timeoutMs;
    const direct = await this.tryDirectFetch(sandboxId, method, suffix, {
      accept: "application/json", body: opts?.body, idempotent: opts?.idempotent ?? true, signal: opts?.signal, timeoutMs,
    });
    if (direct) return this.decodeJson<T>(direct);
    return this.ctrlRequest<T>(method, sbxPath(sandboxId, suffix), { body: opts?.body, signal: opts?.signal, timeoutMs });
  }

  private dataPost<T>(sandboxId: string, subpath: string, body: unknown, idempotent = true, extra?: { signal?: AbortSignal; timeoutMs?: number }): Promise<T> {
    return this.dataRequest<T>(sandboxId, "POST", subpath, { body, idempotent, ...extra });
  }

  private async *dataStream<T>(sandboxId: string, subpath: string, body: unknown, signal?: AbortSignal, timeoutMs?: number): AsyncGenerator<T, void, unknown> {
    const clean = subpath.replace(/^\/+/, "");
    const effTimeout = timeoutMs ?? this.timeoutMs;
    const direct = await this.tryDirectFetch(sandboxId, "POST", clean, {
      accept: "application/x-ndjson", body, idempotent: false, signal, timeoutMs: effTimeout,
    });
    if (direct) { yield* parseNdjsonStream<T>(direct.body, signal); return; }
    const resp = await this.fetchImpl(`${this.baseUrl}${sbxPath(sandboxId, clean)}`, {
      method: "POST",
      headers: this.authHeaders({ Accept: "application/x-ndjson", "Content-Type": "application/json" }),
      body: JSON.stringify(body),
      signal: composeSignal(signal, effTimeout),
    });
    if (!resp.ok) await this.decodeJson(resp);
    yield* parseNdjsonStream<T>(resp.body, signal);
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
  getSandbox(sandboxId: string): Promise<SandboxInstance> { return this.ctrlRequest("GET", sbxPath(sandboxId)); }

  async createSandbox(opts: CreateSandboxOptions = {}): Promise<Sandbox> {
    const { idempotencyKey, autoHibernate, autoDestroy, ...rest } = opts;
    const headers = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined;
    const info = await this.ctrlRequest<SandboxInstance>("POST", "/v1/sandboxes", { body: compact({ auto_start: true, require_linux_exec: false, ...rest }), headers });
    return new Sandbox(this, info, { autoHibernate, autoDestroy });
  }

  async sandbox(sandboxId: string, opts?: { autoHibernate?: boolean; autoDestroy?: boolean }): Promise<Sandbox> {
    return new Sandbox(this, await this.getSandbox(sandboxId), opts);
  }

  startSandbox(sandboxId: string, opts?: { target_node?: string; require_linux_exec?: boolean }): Promise<SandboxInstance> {
    return this.ctrlRequest("POST", sbxPath(sandboxId, "start"), { body: compact({ target_node: opts?.target_node, require_linux_exec: opts?.require_linux_exec ?? false }) });
  }

  async shutdownSandbox(sandboxId: string, mode: "hibernate" | "stop" | "destroy" = "hibernate", graceMs = 5000, keepRemote = false): Promise<Record<string, unknown>> {
    this.leases.invalidate(sandboxId);
    return this.ctrlRequest("POST", sbxPath(sandboxId, "shutdown"), { body: { mode, grace_ms: graceMs, keep_remote: keepRemote } });
  }

  async deleteSandbox(sandboxId: string, keepRemote = false): Promise<Record<string, unknown>> {
    this.leases.invalidate(sandboxId);
    return this.ctrlRequest("DELETE", `${sbxPath(sandboxId)}${keepRemote ? "?keep_remote=true" : ""}`);
  }

  async forkSandbox(sandboxId: string, opts: ForkSandboxOptions = {}): Promise<Sandbox> {
    const { idempotencyKey, ...rest } = opts;
    const headers = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined;
    const child = await this.ctrlRequest<SandboxInstance>("POST", sbxPath(sandboxId, "fork"), { body: compact({ start: true, copy_keychain: false, require_linux_exec: false, ...rest }), headers });
    return new Sandbox(this, child);
  }

  checkpointSandbox(sandboxId: string): Promise<Record<string, unknown>> { return this.ctrlRequest("POST", sbxPath(sandboxId, "checkpoint")); }
  mintLeaseTicket(sandboxId: string, ttlSecs = 60): Promise<LeaseTicket> { return this.ctrlRequest("POST", sbxPath(sandboxId, "lease-ticket"), { body: { ttl_secs: ttlSecs } }); }

  // ---------------- Data Plane: Exec ----------------

  exec(sandboxId: string, command: string[], opts: ExecOptions = {}): Promise<ExecResponse> {
    const { signal, ...rest } = opts;
    return this.dataPost(sandboxId, "exec", compact({ command, workdir: "/workspace", env: {}, auto_wake: true, ...rest }), false, { signal, timeoutMs: this.effectiveTimeoutMs(rest.timeout_ms) });
  }

  execStream(sandboxId: string, command: string[], opts: ExecOptions = {}): AsyncGenerator<ExecStreamEvent, void, unknown> {
    const { signal, ...rest } = opts;
    const stream = this.dataStream<ExecStreamEvent>(sandboxId, "exec/stream", compact({ command, workdir: "/workspace", env: {}, auto_wake: true, ...rest }), signal, this.effectiveTimeoutMs(rest.timeout_ms));
    return this.abortableStream(stream, signal, (ev) => (ev.event === "started" ? ev.exec_id : undefined), (eid) => this.killExec(sandboxId, eid));
  }

  listExecs(sandboxId: string): Promise<ActiveExecInfo[]> { return this.dataRequest(sandboxId, "GET", "execs"); }
  killExec(sandboxId: string, execId: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "POST", `execs/${enc(execId)}/kill`); }

  // ---------------- Data Plane: Workspace FS ----------------

  async fsRead(sandboxId: string, path: string, maxBytes = 4 * 1024 * 1024): Promise<FsReadResponse> {
    const raw = await this.dataPost<FsReadResponse>(sandboxId, "fs/read", { path, max_bytes: maxBytes, auto_wake: true });
    return { ...raw, size_bytes: typeof raw.size_bytes === "number" ? raw.size_bytes : typeof raw.size === "number" ? raw.size : 0 };
  }

  fsWrite(sandboxId: string, path: string, content: string, opts?: { encoding?: "utf-8" | "base64"; append?: boolean }): Promise<Record<string, unknown>> {
    return this.dataPost(sandboxId, "fs/write", { path, content, encoding: opts?.encoding ?? "utf-8", append: opts?.append ?? false, auto_wake: true }, !opts?.append);
  }

  fsWriteBytes(sandboxId: string, path: string, bytes: Uint8Array, opts?: { append?: boolean }): Promise<Record<string, unknown>> {
    return this.fsWrite(sandboxId, path, encodeBase64(bytes), { encoding: "base64", append: opts?.append });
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

  sessionCreate(sandboxId: string, opts?: { kind?: SessionKind; workdir?: string; env?: Record<string, string>; idle_timeout_secs?: number }): Promise<SessionInfo> {
    return this.dataPost(sandboxId, "sessions", compact({ kind: opts?.kind ?? "shell", workdir: opts?.workdir ?? "/workspace", env: opts?.env ?? {}, idle_timeout_secs: opts?.idle_timeout_secs, auto_wake: true }), false);
  }

  async sessionList(sandboxId: string): Promise<SessionInfo[]> { return unwrapList<SessionInfo>(await this.dataRequest<unknown>(sandboxId, "GET", "sessions"), "sessions"); }

  sessionExec(sandboxId: string, sessionId: string, code: string, opts?: { timeout_ms?: number; max_output_bytes?: number; auto_attach_images?: boolean; signal?: AbortSignal }): Promise<SessionExecResponse> {
    return this.dataPost(sandboxId, `sessions/${enc(sessionId)}/exec`, compact({ code, timeout_ms: opts?.timeout_ms, max_output_bytes: opts?.max_output_bytes, auto_attach_images: opts?.auto_attach_images ?? false, auto_wake: true }), false, { signal: opts?.signal, timeoutMs: this.effectiveTimeoutMs(opts?.timeout_ms) });
  }

  sessionExecStream(sandboxId: string, sessionId: string, code: string, opts?: { timeout_ms?: number; max_output_bytes?: number; auto_attach_images?: boolean; signal?: AbortSignal }): AsyncGenerator<SessionStreamEvent, void, unknown> {
    const stream = this.dataStream<SessionStreamEvent>(sandboxId, `sessions/${enc(sessionId)}/exec/stream`, compact({ code, timeout_ms: opts?.timeout_ms, max_output_bytes: opts?.max_output_bytes, auto_attach_images: opts?.auto_attach_images ?? false, auto_wake: true }), opts?.signal, this.effectiveTimeoutMs(opts?.timeout_ms));
    return this.abortableStream(stream, opts?.signal, () => true, () => this.sessionInterrupt(sandboxId, sessionId));
  }

  sessionInterrupt(sandboxId: string, sessionId: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "POST", `sessions/${enc(sessionId)}/interrupt`); }
  sessionClose(sandboxId: string, sessionId: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "DELETE", `sessions/${enc(sessionId)}`); }

  // ---------------- Data Plane: Managed Background Services ----------------

  serviceStart(sandboxId: string, name: string, command: string[], opts?: { workdir?: string; env?: Record<string, string>; ready_regex?: string; wait_ready_ms?: number }): Promise<ServiceInfo> {
    return this.dataPost(sandboxId, "services", compact({ name, command, workdir: opts?.workdir ?? "/workspace", env: opts?.env ?? {}, ready_regex: opts?.ready_regex, wait_ready_ms: opts?.wait_ready_ms, auto_wake: true }), false, { timeoutMs: this.effectiveTimeoutMs(opts?.wait_ready_ms) });
  }

  async serviceList(sandboxId: string): Promise<ServiceInfo[]> { return unwrapList<ServiceInfo>(await this.dataRequest<unknown>(sandboxId, "GET", "services"), "services"); }

  serviceLogs(sandboxId: string, name: string, opts?: { tail?: number; since_seq?: number }): Promise<ServiceLogsResponse> {
    const params = new URLSearchParams({ auto_wake: "true" });
    if (opts?.tail !== undefined) params.set("tail", String(opts.tail));
    if (opts?.since_seq !== undefined) params.set("since_seq", String(opts.since_seq));
    return this.dataRequest(sandboxId, "GET", `services/${enc(name)}/logs`, { query: params.toString() });
  }

  serviceStop(sandboxId: string, name: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "DELETE", `services/${enc(name)}`); }

  // ---------------- Snapshots & Keychain ----------------

  snapshotList(sandboxId: string): Promise<Record<string, unknown>> { return this.ctrlRequest("GET", sbxPath(sandboxId, "snapshots")); }
  snapshotCreate(sandboxId: string, name: string, autoWake = true): Promise<Record<string, unknown>> { return this.ctrlRequest("POST", sbxPath(sandboxId, "snapshots"), { body: { name, auto_wake: autoWake } }); }
  snapshotRestore(sandboxId: string, name: string, autoWake = true): Promise<Record<string, unknown>> { return this.ctrlRequest("POST", sbxPath(sandboxId, `snapshots/${enc(name)}/restore?auto_wake=${autoWake}`)); }
  snapshotDelete(sandboxId: string, name: string): Promise<Record<string, unknown>> { return this.ctrlRequest("DELETE", sbxPath(sandboxId, `snapshots/${enc(name)}`)); }
  keychainList(sandboxId: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "GET", "keychain"); }
  async keychainGet(sandboxId: string, key: string, opts?: KeychainGetOptions): Promise<Record<string, unknown>> {
    const sub = `keychain/${encodeKeychainPath(key)}`;
    if (opts?.raw_ref) return this.ctrlRequest("GET", sbxPath(sandboxId, `${sub}?raw_ref=true`));
    const res = await this.dataRequest<Record<string, unknown>>(sandboxId, "GET", sub);
    if (res && res.source === "vault" && !res.value) return this.ctrlRequest("GET", sbxPath(sandboxId, sub));
    return res;
  }
  keychainSet(sandboxId: string, key: string, valueOrInput: KeychainSetInput): Promise<Record<string, unknown>> {
    const sub = `keychain/${encodeKeychainPath(key)}`;
    if (typeof valueOrInput === "string") return this.dataRequest(sandboxId, "PUT", sub, { body: { value: valueOrInput } });
    const hasVal = valueOrInput.value !== undefined;
    const hasRef = valueOrInput.vault_ref !== undefined;
    if (hasVal === hasRef) throw new Error("keychainSet requires exactly one of value or vault_ref");
    if (hasRef) return this.ctrlRequest("PUT", sbxPath(sandboxId, sub), { body: { vault_ref: valueOrInput.vault_ref } });
    return this.dataRequest(sandboxId, "PUT", sub, { body: { value: valueOrInput.value } });
  }
  keychainDelete(sandboxId: string, key: string): Promise<Record<string, unknown>> { return this.dataRequest(sandboxId, "DELETE", `keychain/${encodeKeychainPath(key)}`); }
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
