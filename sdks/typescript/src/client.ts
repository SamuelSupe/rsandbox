import { errorFromResponse, RSandboxError } from "./errors.js";
import { LeaseTicketCache } from "./lease.js";
import { parseNdjsonStream } from "./stream.js";
import type {
  ActiveExecInfo,
  CreateSandboxOptions,
  ExecOptions,
  ExecResponse,
  ExecStreamEvent,
  ForkSandboxOptions,
  FsGlobResponse,
  FsGrepResponse,
  FsListEntry,
  FsPatchOptions,
  FsPatchResponse,
  FsReadResponse,
  LeaseTicket,
  SandboxInstance,
  SandboxTypePreset,
  ServiceInfo,
  ServiceLogsResponse,
  SessionExecResponse,
  SessionInfo,
  SessionKind,
  SessionStreamEvent,
} from "./types.js";

export interface RSandboxClientOptions {
  baseUrl?: string;
  apiToken?: string;
  directWorker?: boolean;
  ticketTtlSecs?: number;
  timeoutMs?: number;
  fetch?: typeof globalThis.fetch;
}

interface NodeBufferStatic {
  from(data: Uint8Array): { toString(encoding: "base64"): string };
  from(data: string, encoding: "base64"): Uint8Array;
}

function getNodeBuffer(): NodeBufferStatic | undefined {
  const candidate = (globalThis as unknown as { Buffer?: NodeBufferStatic }).Buffer;
  if (candidate && typeof candidate.from === "function") {
    return candidate;
  }
  return undefined;
}

function encodeBase64(bytes: Uint8Array): string {
  const buf = getNodeBuffer();
  if (buf) {
    return buf.from(bytes).toString("base64");
  }
  const chunkSize = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    parts.push(String.fromCharCode(...slice));
  }
  return btoa(parts.join(""));
}

export function decodeBase64(b64: string): Uint8Array {
  const buf = getNodeBuffer();
  if (buf) {
    const raw = buf.from(b64, "base64");
    return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function extractErrorCodeAndMessage(payload: unknown): { code?: string; message: string } {
  if (payload && typeof payload === "object") {
    const rec = payload as Record<string, unknown>;
    const err = rec.error;
    if (err && typeof err === "object") {
      const e = err as Record<string, unknown>;
      return {
        code: typeof e.code === "string" ? e.code : undefined,
        message: typeof e.message === "string" ? e.message : "",
      };
    }
    return {
      code: typeof rec.code === "string" ? rec.code : undefined,
      message: typeof rec.message === "string" ? rec.message : "",
    };
  }
  return { message: "" };
}

function shouldFallbackDirect(status: number, payload: unknown, idempotent: boolean): boolean {
  if (status === 401 || status === 503) return true;
  const { code, message } = extractErrorCodeAndMessage(payload);
  const msg = message.toLowerCase();
  if (status === 403) {
    return msg.includes("lease ticket is scoped") || msg.includes("ticket is scoped");
  }
  if (status === 404) {
    return (
      msg.includes("not loaded") ||
      msg.includes("not found on worker") ||
      msg.includes("slot not found")
    );
  }
  if (status === 409) {
    return (
      code === "LEASE_FENCED" ||
      code === "WORKER_UNAVAILABLE" ||
      msg.includes("shutting down") ||
      msg.includes("closing")
    );
  }
  if (status === 502) {
    return idempotent && code !== "OUTCOME_UNKNOWN";
  }
  return false;
}

function unwrapList<T>(payload: unknown, key: string): T[] {
  if (Array.isArray(payload)) return payload as T[];
  if (payload && typeof payload === "object") {
    const val = (payload as Record<string, unknown>)[key];
    if (Array.isArray(val)) return val as T[];
  }
  throw new RSandboxError(`Unexpected response shape while decoding '${key}' list`);
}

function composeSignal(
  userSignal: AbortSignal | undefined,
  timeoutMs: number | undefined
): AbortSignal | undefined {
  if (!timeoutMs || timeoutMs <= 0) return userSignal;
  if (typeof AbortSignal === "undefined" || typeof AbortSignal.timeout !== "function") {
    return userSignal;
  }
  const tSignal = AbortSignal.timeout(timeoutMs);
  if (!userSignal) return tSignal;
  if (typeof AbortSignal.any === "function") {
    return AbortSignal.any([userSignal, tSignal]);
  }
  return userSignal;
}

function encodeKeychainKeyPath(key: string): string {
  return key
    .replace(/^\/+/, "")
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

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
    const h: Record<string, string> = { Accept: "application/json" };
    if (this.apiToken) {
      h.Authorization = `Bearer ${this.apiToken}`;
    }
    if (extra) Object.assign(h, extra);
    return h;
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
    let payload: unknown = undefined;
    if (text.length > 0) {
      try {
        payload = JSON.parse(text);
      } catch {
        payload = undefined;
      }
    }
    if (!resp.ok) {
      throw errorFromResponse(resp.status, text, payload);
    }
    return payload as T;
  }

  private async ctrlRequest<T>(
    method: string,
    path: string,
    opts?: {
      body?: unknown;
      headers?: Record<string, string>;
      signal?: AbortSignal;
      timeoutMs?: number;
    }
  ): Promise<T> {
    const headers = this.authHeaders(opts?.headers);
    let bodyStr: string | undefined;
    if (opts?.body !== undefined) {
      headers["Content-Type"] = "application/json";
      bodyStr = JSON.stringify(opts.body);
    }
    const resp = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: bodyStr,
      signal: composeSignal(opts?.signal, opts?.timeoutMs ?? this.timeoutMs),
    });
    return this.decodeJson<T>(resp);
  }

  private getOrMintTicket(
    sandboxId: string,
    signal?: AbortSignal
  ): Promise<LeaseTicket | undefined> {
    return this.leases.getOrMint(sandboxId, () =>
      this.ctrlRequest<LeaseTicket>(
        "POST",
        `/v1/sandboxes/${encodeURIComponent(sandboxId)}/lease-ticket`,
        { body: { ttl_secs: this.ticketTtlSecs }, signal }
      )
    );
  }

  private async dataRequest<T>(
    sandboxId: string,
    method: string,
    subpath: string,
    opts?: {
      body?: unknown;
      query?: string;
      idempotent?: boolean;
      signal?: AbortSignal;
      timeoutMs?: number;
    }
  ): Promise<T> {
    const suffix = opts?.query
      ? `${subpath.replace(/^\/+/, "")}?${opts.query}`
      : subpath.replace(/^\/+/, "");
    const idempotent = opts?.idempotent ?? true;
    const effTimeout = opts?.timeoutMs ?? this.timeoutMs;

    if (this.directWorker) {
      const ticket = await this.getOrMintTicket(sandboxId, opts?.signal);
      if (ticket) {
        const directUrl = `${ticket.worker_direct_url}/worker/v1/sandboxes/${encodeURIComponent(ticket.sandbox_id)}/${suffix}`;
        const headers: Record<string, string> = {
          Accept: "application/json",
          "X-Lease-Ticket": ticket.ticket,
        };
        let bodyStr: string | undefined;
        if (opts?.body !== undefined) {
          headers["Content-Type"] = "application/json";
          bodyStr = JSON.stringify(opts.body);
        }
        try {
          const resp = await this.fetchImpl(directUrl, {
            method,
            headers,
            body: bodyStr,
            signal: composeSignal(opts?.signal, effTimeout),
          });
          if (resp.ok) {
            return this.decodeJson<T>(resp);
          }
          const text = await resp.text();
          let payload: unknown;
          try {
            payload = text ? JSON.parse(text) : undefined;
          } catch {
            payload = undefined;
          }
          if (shouldFallbackDirect(resp.status, payload, idempotent)) {
            this.leases.invalidate(sandboxId, ticket.ticket);
          } else {
            throw errorFromResponse(resp.status, text, payload);
          }
        } catch (err) {
          if (err instanceof RSandboxError) throw err;
          if (opts?.signal?.aborted) throw err;
          if (err instanceof TypeError) {
            this.leases.markUnreachable(sandboxId, ticket.ticket);
            if (!idempotent) {
              // On fetch TypeError (DNS / ECONNREFUSED), only fall back if it looks like a pre-connect error
              // (safe for unreachable worker endpoints). Non-TypeError errors (e.g. TimeoutError) rethrow.
            }
          } else {
            this.leases.invalidate(sandboxId, ticket.ticket);
            throw err;
          }
        }
      }
    }

    return this.ctrlRequest<T>(
      method,
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/${suffix}`,
      { body: opts?.body, signal: opts?.signal, timeoutMs: effTimeout }
    );
  }

  private async *dataStream<T>(
    sandboxId: string,
    subpath: string,
    body: unknown,
    signal?: AbortSignal,
    timeoutMs?: number
  ): AsyncGenerator<T, void, unknown> {
    const cleanSub = subpath.replace(/^\/+/, "");
    const effTimeout = timeoutMs ?? this.timeoutMs;

    if (this.directWorker) {
      const ticket = await this.getOrMintTicket(sandboxId, signal);
      if (ticket) {
        const directUrl = `${ticket.worker_direct_url}/worker/v1/sandboxes/${encodeURIComponent(ticket.sandbox_id)}/${cleanSub}`;
        let directResp: Response | undefined;
        try {
          const resp = await this.fetchImpl(directUrl, {
            method: "POST",
            headers: {
              Accept: "application/x-ndjson",
              "Content-Type": "application/json",
              "X-Lease-Ticket": ticket.ticket,
            },
            body: JSON.stringify(body),
            signal: composeSignal(signal, effTimeout),
          });
          if (resp.ok) {
            directResp = resp;
          } else {
            const text = await resp.text();
            let payload: unknown;
            try {
              payload = text ? JSON.parse(text) : undefined;
            } catch {
              payload = undefined;
            }
            if (shouldFallbackDirect(resp.status, payload, false)) {
              this.leases.invalidate(sandboxId, ticket.ticket);
            } else {
              throw errorFromResponse(resp.status, text, payload);
            }
          }
        } catch (err) {
          if (err instanceof RSandboxError) throw err;
          if (signal?.aborted) throw err;
          if (err instanceof TypeError) {
            this.leases.markUnreachable(sandboxId, ticket.ticket);
          } else {
            this.leases.invalidate(sandboxId, ticket.ticket);
            throw err;
          }
        }

        // Stream NDJSON strictly OUTSIDE the fallback try/catch so mid-stream errors or
        // consumer exceptions never re-execute the command on the controller!
        if (directResp) {
          yield* parseNdjsonStream<T>(directResp.body, signal);
          return;
        }
      }
    }

    const resp = await this.fetchImpl(
      `${this.baseUrl}/v1/sandboxes/${encodeURIComponent(sandboxId)}/${cleanSub}`,
      {
        method: "POST",
        headers: this.authHeaders({
          Accept: "application/x-ndjson",
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
        signal: composeSignal(signal, effTimeout),
      }
    );
    if (!resp.ok) {
      await this.decodeJson(resp);
    }
    yield* parseNdjsonStream<T>(resp.body, signal);
  }

  // ---------------- Cluster / Control Plane ----------------

  healthz(): Promise<{ ok: boolean }> {
    return this.ctrlRequest("GET", "/v1/healthz");
  }

  readyz(): Promise<Record<string, unknown>> {
    return this.ctrlRequest("GET", "/v1/readyz");
  }

  metrics(): Promise<Record<string, unknown>> {
    return this.ctrlRequest("GET", "/v1/metrics");
  }

  listProfiles(): Promise<Array<Record<string, unknown>>> {
    return this.ctrlRequest("GET", "/v1/profiles");
  }

  upsertProfile(profile: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.ctrlRequest("POST", "/v1/profiles", { body: profile });
  }

  listTypes(): Promise<Array<Record<string, unknown>>> {
    return this.ctrlRequest("GET", "/v1/types");
  }

  listTypePresets(profile?: string): Promise<SandboxTypePreset[]> {
    const q = profile ? `?profile=${encodeURIComponent(profile)}` : "";
    return this.ctrlRequest("GET", `/v1/types/presets${q}`);
  }

  upsertType(sandboxType: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.ctrlRequest("POST", "/v1/types", { body: sandboxType });
  }

  listSandboxes(): Promise<SandboxInstance[]> {
    return this.ctrlRequest("GET", "/v1/sandboxes");
  }

  getSandbox(sandboxId: string): Promise<SandboxInstance> {
    return this.ctrlRequest("GET", `/v1/sandboxes/${encodeURIComponent(sandboxId)}`);
  }

  async createSandbox(opts: CreateSandboxOptions = {}): Promise<Sandbox> {
    const { idempotencyKey, autoHibernate, autoDestroy, ...rest } = opts;
    const body = {
      auto_start: true,
      require_linux_exec: false,
      ...rest,
    };
    const headers = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined;
    const info = await this.ctrlRequest<SandboxInstance>("POST", "/v1/sandboxes", {
      body,
      headers,
    });
    return new Sandbox(this, info, { autoHibernate, autoDestroy });
  }

  async sandbox(
    sandboxId: string,
    opts?: { autoHibernate?: boolean; autoDestroy?: boolean }
  ): Promise<Sandbox> {
    const info = await this.getSandbox(sandboxId);
    return new Sandbox(this, info, opts);
  }

  startSandbox(
    sandboxId: string,
    opts?: { target_node?: string; require_linux_exec?: boolean }
  ): Promise<SandboxInstance> {
    return this.ctrlRequest("POST", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/start`, {
      body: {
        target_node: opts?.target_node,
        require_linux_exec: opts?.require_linux_exec ?? false,
      },
    });
  }

  async shutdownSandbox(
    sandboxId: string,
    mode: "hibernate" | "stop" | "destroy" = "hibernate",
    graceMs = 5000,
    keepRemote = false
  ): Promise<Record<string, unknown>> {
    this.leases.invalidate(sandboxId);
    return this.ctrlRequest("POST", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/shutdown`, {
      body: { mode, grace_ms: graceMs, keep_remote: keepRemote },
    });
  }

  async deleteSandbox(sandboxId: string, keepRemote = false): Promise<Record<string, unknown>> {
    this.leases.invalidate(sandboxId);
    const q = keepRemote ? "?keep_remote=true" : "";
    return this.ctrlRequest("DELETE", `/v1/sandboxes/${encodeURIComponent(sandboxId)}${q}`);
  }

  async forkSandbox(sandboxId: string, opts: ForkSandboxOptions = {}): Promise<Sandbox> {
    const { idempotencyKey, ...rest } = opts;
    const body = { start: true, copy_keychain: false, require_linux_exec: false, ...rest };
    const headers = idempotencyKey ? { "Idempotency-Key": idempotencyKey } : undefined;
    const child = await this.ctrlRequest<SandboxInstance>(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/fork`,
      { body, headers }
    );
    return new Sandbox(this, child);
  }

  checkpointSandbox(sandboxId: string): Promise<Record<string, unknown>> {
    return this.ctrlRequest("POST", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/checkpoint`);
  }

  mintLeaseTicket(sandboxId: string, ttlSecs = 60): Promise<LeaseTicket> {
    return this.ctrlRequest("POST", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/lease-ticket`, {
      body: { ttl_secs: ttlSecs },
    });
  }

  // ---------------- Data Plane: Exec ----------------

  exec(sandboxId: string, command: string[], opts: ExecOptions = {}): Promise<ExecResponse> {
    const { signal, ...rest } = opts;
    return this.dataRequest(sandboxId, "POST", "exec", {
      body: { command, workdir: "/workspace", env: {}, auto_wake: true, ...rest },
      idempotent: false,
      signal,
      timeoutMs: this.effectiveTimeoutMs(rest.timeout_ms),
    });
  }

  async *execStream(
    sandboxId: string,
    command: string[],
    opts: ExecOptions = {}
  ): AsyncGenerator<ExecStreamEvent, void, unknown> {
    const { signal, ...rest } = opts;
    let activeExecId: string | undefined;
    const onAbort = () => {
      if (activeExecId) {
        const eid = activeExecId;
        activeExecId = undefined;
        void this.killExec(sandboxId, eid).catch(() => {});
      }
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      for await (const ev of this.dataStream<ExecStreamEvent>(
        sandboxId,
        "exec/stream",
        { command, workdir: "/workspace", env: {}, auto_wake: true, ...rest },
        signal,
        this.effectiveTimeoutMs(rest.timeout_ms)
      )) {
        if (ev.event === "started") {
          activeExecId = ev.exec_id;
          if (signal?.aborted) {
            onAbort();
          }
        } else if (ev.event === "exit" || ev.event === "error") {
          activeExecId = undefined;
        }
        yield ev;
      }
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
  }

  listExecs(sandboxId: string): Promise<ActiveExecInfo[]> {
    return this.dataRequest(sandboxId, "GET", "execs", { idempotent: true });
  }

  killExec(sandboxId: string, execId: string): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "POST", `execs/${encodeURIComponent(execId)}/kill`, {
      idempotent: true,
    });
  }

  // ---------------- Data Plane: Workspace FS ----------------

  async fsRead(sandboxId: string, path: string, maxBytes = 4 * 1024 * 1024): Promise<FsReadResponse> {
    const raw = await this.dataRequest<FsReadResponse>(sandboxId, "POST", "fs/read", {
      body: { path, max_bytes: maxBytes, auto_wake: true },
      idempotent: true,
    });
    const sizeBytes =
      typeof raw.size_bytes === "number"
        ? raw.size_bytes
        : typeof raw.size === "number"
          ? raw.size
          : 0;
    return { ...raw, size_bytes: sizeBytes };
  }

  fsWrite(
    sandboxId: string,
    path: string,
    content: string,
    opts?: { encoding?: "utf-8" | "base64"; append?: boolean }
  ): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "POST", "fs/write", {
      body: {
        path,
        content,
        encoding: opts?.encoding ?? "utf-8",
        append: opts?.append ?? false,
        auto_wake: true,
      },
      idempotent: !opts?.append,
    });
  }

  fsWriteBytes(
    sandboxId: string,
    path: string,
    bytes: Uint8Array,
    opts?: { append?: boolean }
  ): Promise<Record<string, unknown>> {
    return this.fsWrite(sandboxId, path, encodeBase64(bytes), {
      encoding: "base64",
      append: opts?.append,
    });
  }

  fsPatch(sandboxId: string, path: string, opts: FsPatchOptions): Promise<FsPatchResponse> {
    const body: Record<string, unknown> = {
      path,
      dry_run: opts.dry_run ?? false,
      auto_wake: opts.auto_wake ?? true,
    };
    if (opts.diff !== undefined) {
      body.mode = "unified_diff";
      body.diff = opts.diff;
    } else if (opts.edits !== undefined) {
      body.mode = "search_replace";
      body.edits = opts.edits;
    } else {
      throw new RSandboxError("fsPatch requires either 'edits' or 'diff'");
    }
    return this.dataRequest(sandboxId, "POST", "fs/patch", {
      body,
      idempotent: opts.dry_run ?? false,
    });
  }

  fsGlob(
    sandboxId: string,
    pattern: string,
    opts?: { base_path?: string; include_dirs?: boolean; max_results?: number }
  ): Promise<FsGlobResponse> {
    return this.dataRequest(sandboxId, "POST", "fs/glob", {
      body: {
        pattern,
        base_path: opts?.base_path,
        include_dirs: opts?.include_dirs ?? false,
        max_results: opts?.max_results ?? 500,
        auto_wake: true,
      },
      idempotent: true,
    });
  }

  fsGrep(
    sandboxId: string,
    pattern: string,
    opts?: {
      fixed_strings?: boolean;
      case_insensitive?: boolean;
      base_path?: string;
      glob?: string;
      context_before?: number;
      context_after?: number;
      max_matches?: number;
    }
  ): Promise<FsGrepResponse> {
    return this.dataRequest(sandboxId, "POST", "fs/grep", {
      body: {
        pattern,
        fixed_strings: opts?.fixed_strings ?? false,
        case_insensitive: opts?.case_insensitive ?? false,
        base_path: opts?.base_path,
        glob: opts?.glob,
        context_before: opts?.context_before ?? 0,
        context_after: opts?.context_after ?? 0,
        max_matches: opts?.max_matches ?? 100,
        auto_wake: true,
      },
      idempotent: true,
    });
  }

  fsList(sandboxId: string, path = "/workspace"): Promise<FsListEntry[]> {
    return this.dataRequest(sandboxId, "POST", "fs/list", {
      body: { path, auto_wake: true },
      idempotent: true,
    });
  }

  fsMkdir(sandboxId: string, path: string): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "POST", "fs/mkdir", {
      body: { path, auto_wake: true },
      idempotent: true,
    });
  }

  fsDelete(sandboxId: string, path: string, recursive = false): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "POST", "fs/delete", {
      body: { path, recursive, auto_wake: true },
      idempotent: false,
    });
  }

  // ---------------- Data Plane: Built-in SQLite ----------------

  dbQuery(
    sandboxId: string,
    sql: string,
    opts?: { params?: unknown; db_path?: string; max_rows?: number; timeout_ms?: number }
  ): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "POST", "db/query", {
      body: {
        db_path: opts?.db_path ?? "/workspace/data.db",
        sql,
        params: opts?.params ?? null,
        max_rows: opts?.max_rows ?? 500,
        timeout_ms: opts?.timeout_ms,
        auto_wake: true,
      },
      idempotent: true,
      timeoutMs: this.effectiveTimeoutMs(opts?.timeout_ms),
    });
  }

  dbExec(
    sandboxId: string,
    sql?: string,
    opts?: {
      params?: unknown;
      statements?: Array<Record<string, unknown>>;
      db_path?: string;
      timeout_ms?: number;
    }
  ): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "POST", "db/exec", {
      body: {
        db_path: opts?.db_path ?? "/workspace/data.db",
        sql: sql ?? null,
        params: opts?.params ?? null,
        statements: opts?.statements ?? [],
        timeout_ms: opts?.timeout_ms,
        auto_wake: true,
      },
      idempotent: false,
      timeoutMs: this.effectiveTimeoutMs(opts?.timeout_ms),
    });
  }

  dbSchema(sandboxId: string, dbPath = "/workspace/data.db"): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "POST", "db/schema", {
      body: { db_path: dbPath, auto_wake: true },
      idempotent: true,
    });
  }

  // ---------------- Data Plane: Persistent Sessions ----------------

  sessionCreate(
    sandboxId: string,
    opts?: {
      kind?: SessionKind;
      workdir?: string;
      env?: Record<string, string>;
      idle_timeout_secs?: number;
    }
  ): Promise<SessionInfo> {
    return this.dataRequest(sandboxId, "POST", "sessions", {
      body: {
        kind: opts?.kind ?? "shell",
        workdir: opts?.workdir ?? "/workspace",
        env: opts?.env ?? {},
        idle_timeout_secs: opts?.idle_timeout_secs,
        auto_wake: true,
      },
      idempotent: false,
    });
  }

  async sessionList(sandboxId: string): Promise<SessionInfo[]> {
    const raw = await this.dataRequest<unknown>(sandboxId, "GET", "sessions", { idempotent: true });
    return unwrapList<SessionInfo>(raw, "sessions");
  }

  sessionExec(
    sandboxId: string,
    sessionId: string,
    code: string,
    opts?: {
      timeout_ms?: number;
      max_output_bytes?: number;
      auto_attach_images?: boolean;
      signal?: AbortSignal;
    }
  ): Promise<SessionExecResponse> {
    return this.dataRequest(sandboxId, "POST", `sessions/${encodeURIComponent(sessionId)}/exec`, {
      body: {
        code,
        timeout_ms: opts?.timeout_ms,
        max_output_bytes: opts?.max_output_bytes,
        auto_attach_images: opts?.auto_attach_images ?? false,
        auto_wake: true,
      },
      idempotent: false,
      signal: opts?.signal,
      timeoutMs: this.effectiveTimeoutMs(opts?.timeout_ms),
    });
  }

  async *sessionExecStream(
    sandboxId: string,
    sessionId: string,
    code: string,
    opts?: { timeout_ms?: number; auto_attach_images?: boolean; signal?: AbortSignal }
  ): AsyncGenerator<SessionStreamEvent, void, unknown> {
    const signal = opts?.signal;
    let running = false;
    const onAbort = () => {
      if (running) {
        running = false;
        void this.sessionInterrupt(sandboxId, sessionId).catch(() => {});
      }
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    try {
      for await (const ev of this.dataStream<SessionStreamEvent>(
        sandboxId,
        `sessions/${encodeURIComponent(sessionId)}/exec/stream`,
        {
          code,
          timeout_ms: opts?.timeout_ms,
          auto_attach_images: opts?.auto_attach_images ?? false,
          auto_wake: true,
        },
        signal,
        this.effectiveTimeoutMs(opts?.timeout_ms)
      )) {
        if (ev.event === "started") {
          running = true;
          if (signal?.aborted) onAbort();
        } else if (ev.event === "exit" || ev.event === "error") {
          running = false;
        }
        yield ev;
      }
    } finally {
      signal?.removeEventListener("abort", onAbort);
    }
  }

  sessionInterrupt(sandboxId: string, sessionId: string): Promise<Record<string, unknown>> {
    return this.dataRequest(
      sandboxId,
      "POST",
      `sessions/${encodeURIComponent(sessionId)}/interrupt`,
      { idempotent: true }
    );
  }

  sessionClose(sandboxId: string, sessionId: string): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "DELETE", `sessions/${encodeURIComponent(sessionId)}`, {
      idempotent: true,
    });
  }

  // ---------------- Data Plane: Managed Background Services ----------------

  serviceStart(
    sandboxId: string,
    name: string,
    command: string[],
    opts?: {
      workdir?: string;
      env?: Record<string, string>;
      ready_regex?: string;
      wait_ready_ms?: number;
    }
  ): Promise<ServiceInfo> {
    return this.dataRequest(sandboxId, "POST", "services", {
      body: {
        name,
        command,
        workdir: opts?.workdir ?? "/workspace",
        env: opts?.env ?? {},
        ready_regex: opts?.ready_regex,
        wait_ready_ms: opts?.wait_ready_ms,
        auto_wake: true,
      },
      idempotent: false,
      timeoutMs: this.effectiveTimeoutMs(opts?.wait_ready_ms),
    });
  }

  async serviceList(sandboxId: string): Promise<ServiceInfo[]> {
    const raw = await this.dataRequest<unknown>(sandboxId, "GET", "services", { idempotent: true });
    return unwrapList<ServiceInfo>(raw, "services");
  }

  serviceLogs(
    sandboxId: string,
    name: string,
    opts?: { tail?: number; since_seq?: number }
  ): Promise<ServiceLogsResponse> {
    const params = new URLSearchParams({ auto_wake: "true" });
    if (opts?.tail !== undefined) params.set("tail", String(opts.tail));
    if (opts?.since_seq !== undefined) params.set("since_seq", String(opts.since_seq));
    return this.dataRequest(sandboxId, "GET", `services/${encodeURIComponent(name)}/logs`, {
      query: params.toString(),
      idempotent: true,
    });
  }

  serviceStop(sandboxId: string, name: string): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "DELETE", `services/${encodeURIComponent(name)}`, {
      idempotent: true,
    });
  }

  // ---------------- Snapshots & Keychain ----------------

  snapshotList(sandboxId: string): Promise<Record<string, unknown>> {
    return this.ctrlRequest("GET", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/snapshots`);
  }

  snapshotCreate(
    sandboxId: string,
    name: string,
    autoWake = true
  ): Promise<Record<string, unknown>> {
    return this.ctrlRequest("POST", `/v1/sandboxes/${encodeURIComponent(sandboxId)}/snapshots`, {
      body: { name, auto_wake: autoWake },
    });
  }

  snapshotRestore(
    sandboxId: string,
    name: string,
    autoWake = true
  ): Promise<Record<string, unknown>> {
    return this.ctrlRequest(
      "POST",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/snapshots/${encodeURIComponent(name)}/restore?auto_wake=${autoWake}`
    );
  }

  snapshotDelete(sandboxId: string, name: string): Promise<Record<string, unknown>> {
    return this.ctrlRequest(
      "DELETE",
      `/v1/sandboxes/${encodeURIComponent(sandboxId)}/snapshots/${encodeURIComponent(name)}`
    );
  }

  keychainList(sandboxId: string): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "GET", "keychain", { idempotent: true });
  }

  keychainGet(sandboxId: string, key: string): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "GET", `keychain/${encodeKeychainKeyPath(key)}`, {
      idempotent: true,
    });
  }

  keychainSet(sandboxId: string, key: string, value: string): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "PUT", `keychain/${encodeKeychainKeyPath(key)}`, {
      body: { value },
      idempotent: true,
    });
  }

  keychainDelete(sandboxId: string, key: string): Promise<Record<string, unknown>> {
    return this.dataRequest(sandboxId, "DELETE", `keychain/${encodeKeychainKeyPath(key)}`, {
      idempotent: true,
    });
  }
}

export class Sandbox {
  readonly id: string;
  info: SandboxInstance;
  private readonly autoHibernate: boolean;
  private readonly autoDestroy: boolean;

  constructor(
    private readonly client: RSandboxClient,
    info: SandboxInstance,
    opts?: { autoHibernate?: boolean; autoDestroy?: boolean }
  ) {
    this.info = info;
    this.id = info.id;
    this.autoHibernate = opts?.autoHibernate ?? false;
    this.autoDestroy = opts?.autoDestroy ?? false;
  }

  async refresh(): Promise<SandboxInstance> {
    this.info = await this.client.getSandbox(this.id);
    return this.info;
  }

  readonly fs = {
    read: (path: string, maxBytes?: number) => this.client.fsRead(this.id, path, maxBytes),
    readBytes: async (path: string, maxBytes?: number): Promise<Uint8Array> => {
      const r = await this.client.fsRead(this.id, path, maxBytes);
      return r.encoding === "base64" ? decodeBase64(r.content) : new TextEncoder().encode(r.content);
    },
    write: (
      path: string,
      content: string,
      opts?: { encoding?: "utf-8" | "base64"; append?: boolean }
    ) => this.client.fsWrite(this.id, path, content, opts),
    writeBytes: (path: string, bytes: Uint8Array, opts?: { append?: boolean }) =>
      this.client.fsWriteBytes(this.id, path, bytes, opts),
    patch: (path: string, opts: FsPatchOptions) => this.client.fsPatch(this.id, path, opts),
    glob: (
      pattern: string,
      opts?: { base_path?: string; include_dirs?: boolean; max_results?: number }
    ) => this.client.fsGlob(this.id, pattern, opts),
    grep: (
      pattern: string,
      opts?: {
        fixed_strings?: boolean;
        case_insensitive?: boolean;
        base_path?: string;
        glob?: string;
        context_before?: number;
        context_after?: number;
        max_matches?: number;
      }
    ) => this.client.fsGrep(this.id, pattern, opts),
    list: (path?: string) => this.client.fsList(this.id, path),
    mkdir: (path: string) => this.client.fsMkdir(this.id, path),
    delete: (path: string, recursive?: boolean) => this.client.fsDelete(this.id, path, recursive),
  };

  readonly db = {
    query: (
      sql: string,
      opts?: { params?: unknown; db_path?: string; max_rows?: number; timeout_ms?: number }
    ) => this.client.dbQuery(this.id, sql, opts),
    exec: (
      sql?: string,
      opts?: {
        params?: unknown;
        statements?: Array<Record<string, unknown>>;
        db_path?: string;
        timeout_ms?: number;
      }
    ) => this.client.dbExec(this.id, sql, opts),
    schema: (dbPath?: string) => this.client.dbSchema(this.id, dbPath),
  };

  readonly sessions = {
    create: (opts?: {
      kind?: SessionKind;
      workdir?: string;
      env?: Record<string, string>;
      idle_timeout_secs?: number;
    }) => this.client.sessionCreate(this.id, opts),
    list: () => this.client.sessionList(this.id),
    exec: (
      sessionId: string,
      code: string,
      opts?: {
        timeout_ms?: number;
        max_output_bytes?: number;
        auto_attach_images?: boolean;
        signal?: AbortSignal;
      }
    ) => this.client.sessionExec(this.id, sessionId, code, opts),
    execStream: (
      sessionId: string,
      code: string,
      opts?: { timeout_ms?: number; auto_attach_images?: boolean; signal?: AbortSignal }
    ) => this.client.sessionExecStream(this.id, sessionId, code, opts),
    interrupt: (sessionId: string) => this.client.sessionInterrupt(this.id, sessionId),
    close: (sessionId: string) => this.client.sessionClose(this.id, sessionId),
  };

  readonly services = {
    start: (
      name: string,
      command: string[],
      opts?: {
        workdir?: string;
        env?: Record<string, string>;
        ready_regex?: string;
        wait_ready_ms?: number;
      }
    ) => this.client.serviceStart(this.id, name, command, opts),
    list: () => this.client.serviceList(this.id),
    logs: (name: string, opts?: { tail?: number; since_seq?: number }) =>
      this.client.serviceLogs(this.id, name, opts),
    stop: (name: string) => this.client.serviceStop(this.id, name),
  };

  readonly snapshots = {
    list: () => this.client.snapshotList(this.id),
    create: (name: string) => this.client.snapshotCreate(this.id, name),
    restore: (name: string) => this.client.snapshotRestore(this.id, name),
    delete: (name: string) => this.client.snapshotDelete(this.id, name),
  };

  readonly keychain = {
    list: () => this.client.keychainList(this.id),
    get: (key: string) => this.client.keychainGet(this.id, key),
    set: (key: string, value: string) => this.client.keychainSet(this.id, key, value),
    delete: (key: string) => this.client.keychainDelete(this.id, key),
  };

  exec(command: string[], opts?: ExecOptions): Promise<ExecResponse> {
    return this.client.exec(this.id, command, opts);
  }

  execStream(command: string[], opts?: ExecOptions): AsyncGenerator<ExecStreamEvent, void, unknown> {
    return this.client.execStream(this.id, command, opts);
  }

  listExecs(): Promise<ActiveExecInfo[]> {
    return this.client.listExecs(this.id);
  }

  killExec(execId: string): Promise<Record<string, unknown>> {
    return this.client.killExec(this.id, execId);
  }

  fork(opts?: ForkSandboxOptions): Promise<Sandbox> {
    return this.client.forkSandbox(this.id, opts);
  }

  checkpoint(): Promise<Record<string, unknown>> {
    return this.client.checkpointSandbox(this.id);
  }

  hibernate(): Promise<Record<string, unknown>> {
    return this.client.shutdownSandbox(this.id, "hibernate");
  }

  stop(): Promise<Record<string, unknown>> {
    return this.client.shutdownSandbox(this.id, "stop");
  }

  destroy(keepRemote = false): Promise<Record<string, unknown>> {
    return this.client.deleteSandbox(this.id, keepRemote);
  }

  async [Symbol.asyncDispose](): Promise<void> {
    if (this.autoDestroy) {
      await this.destroy().catch(() => {});
    } else if (this.autoHibernate) {
      await this.hibernate().catch(() => {});
    }
  }
}
