import { readNdjsonStream } from './stream';
import type {
  ActiveExecInfo,
  AuditListResponse,
  CreateSandboxRequest,
  DbExecOutput,
  DbQueryOutput,
  DbSchemaOutput,
  ExecRequest,
  ExecStreamEvent,
  ForkSandboxRequest,
  FsEntryInfo,
  FsGlobOutput,
  FsGrepOutput,
  FsPatchOutput,
  FsPatchRequest,
  FsReadOutput,
  FsWriteOutput,
  ImageManifest,
  ImagePullStreamEvent,
  KeychainEntry,
  KeychainMeta,
  LeaseTicketResponse,
  McpRpcOutcome,
  MetricsSnapshot,
  NodeRecord,
  PtyTicketResponse,
  PullImageRequest,
  ReadinessResponse,
  SandboxInstance,
  SandboxNetEventRecord,
  SandboxProfile,
  SandboxType,
  SandboxTypePreset,
  ServiceInfo,
  ServiceLogsResponse,
  SessionExecResponse,
  SessionInfo,
  SessionKind,
  ShutdownSandboxRequest,
  SnapshotMeta,
  UiBootstrapResponse,
} from './types';

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

export function isAbortError(err: unknown): boolean {
  return err instanceof DOMException
    ? err.name === 'AbortError'
    : err instanceof Error && err.name === 'AbortError';
}

export function describeError(err: unknown): string {
  if (err instanceof ApiError) {
    return `${err.message} (${err.code})`;
  }
  if (err instanceof TypeError) {
    return 'Network error: unable to reach rsandboxd controller (Failed to fetch)';
  }
  if (err instanceof Error) return err.message;
  return String(err);
}

let activeToken: string | null = null;
let onUnauthorizedHandler: (() => void) | null = null;

export function setApiToken(token: string | null) {
  activeToken = token && token.trim().length > 0 ? token.trim() : null;
}

export function getApiToken(): string | null {
  return activeToken;
}

export function setOnUnauthorized(fn: (() => void) | null) {
  onUnauthorizedHandler = fn;
}

async function parseErrorResponse(resp: Response): Promise<ApiError> {
  const reqId = resp.headers.get('x-request-id') ?? undefined;
  let code = `HTTP_${resp.status}`;
  let message = resp.statusText || `Request failed (${resp.status})`;
  try {
    const text = await resp.text();
    if (text) {
      const parsed = JSON.parse(text);
      if (parsed?.error?.code) code = String(parsed.error.code);
      if (parsed?.error?.message) message = String(parsed.error.message);
      else if (typeof parsed?.message === 'string') message = parsed.message;
    }
  } catch {
    // keep fallback message
  }
  return new ApiError(resp.status, code, message, reqId);
}

interface RequestOpts {
  method?: string;
  body?: unknown;
  headers?: Record<string, string>;
  skipAuth?: boolean;
  overrideToken?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    const timer = window.setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      window.clearTimeout(timer);
      reject(new DOMException('Aborted', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

async function fetchWithRetry(
  path: string,
  init: RequestInit,
  opts: { callerSignal?: AbortSignal; timeoutMs?: number; idempotentGet: boolean },
): Promise<Response> {
  const maxAttempts = opts.idempotentGet ? 2 : 1;
  let lastErr: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (opts.callerSignal?.aborted) {
      throw new DOMException('Aborted', 'AbortError');
    }
    const controller = new AbortController();
    const onCallerAbort = () => controller.abort();
    opts.callerSignal?.addEventListener('abort', onCallerAbort, { once: true });
    let timedOut = false;
    const timeoutId =
      opts.timeoutMs && opts.timeoutMs > 0
        ? window.setTimeout(() => {
            timedOut = true;
            controller.abort();
          }, opts.timeoutMs)
        : null;

    try {
      const resp = await fetch(path, { ...init, signal: controller.signal });
      return resp;
    } catch (err) {
      if (timedOut) {
        lastErr = new ApiError(504, 'CLIENT_TIMEOUT', `Request timed out after ${opts.timeoutMs}ms`);
      } else {
        lastErr = err;
      }
      // If aborted by caller (unmount / superseded poll), abort immediately without retry.
      if (opts.callerSignal?.aborted || isAbortError(err)) {
        if (!timedOut) throw err;
      }
      // Single quiet retry on transient socket-close / keep-alive race for idempotent GETs.
      const isTransientNet = err instanceof TypeError;
      if (attempt < maxAttempts && isTransientNet) {
        await sleep(150, opts.callerSignal);
        continue;
      }
      throw lastErr;
    } finally {
      if (timeoutId !== null) window.clearTimeout(timeoutId);
      opts.callerSignal?.removeEventListener('abort', onCallerAbort);
    }
  }
  throw lastErr;
}

async function requestJson<T>(path: string, opts: RequestOpts = {}): Promise<T> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...(opts.headers ?? {}),
  };
  const tok = opts.overrideToken ?? activeToken;
  if (!opts.skipAuth && tok) {
    headers['Authorization'] = `Bearer ${tok}`;
  }
  let bodyStr: string | undefined;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    bodyStr = JSON.stringify(opts.body);
  }

  const resp = await fetchWithRetry(
    path,
    { method, headers, body: bodyStr },
    {
      callerSignal: opts.signal,
      timeoutMs: opts.timeoutMs ?? (method === 'GET' ? 15_000 : undefined),
      idempotentGet: method === 'GET',
    },
  );
  if (!resp.ok) {
    const err = await parseErrorResponse(resp);
    if (resp.status === 401 && !opts.overrideToken && !opts.skipAuth) {
      onUnauthorizedHandler?.();
    }
    throw err;
  }
  if (resp.status === 204) {
    return undefined as T;
  }
  return (await resp.json()) as T;
}

async function requestText(path: string, opts: RequestOpts = {}): Promise<string> {
  const method = opts.method ?? 'GET';
  const headers: Record<string, string> = {
    ...(opts.headers ?? {}),
  };
  const tok = opts.overrideToken ?? activeToken;
  if (!opts.skipAuth && tok) {
    headers['Authorization'] = `Bearer ${tok}`;
  }
  const resp = await fetchWithRetry(
    path,
    { method, headers },
    {
      callerSignal: opts.signal,
      timeoutMs: opts.timeoutMs ?? 15_000,
      idempotentGet: method === 'GET',
    },
  );
  if (!resp.ok) {
    const err = await parseErrorResponse(resp);
    if (resp.status === 401 && !opts.overrideToken && !opts.skipAuth) {
      onUnauthorizedHandler?.();
    }
    throw err;
  }
  return await resp.text();
}

export const api = {
  // Public probes
  bootstrap: (signal?: AbortSignal) =>
    requestJson<UiBootstrapResponse>('/v1/ui/bootstrap', { skipAuth: true, signal }),
  readyz: (signal?: AbortSignal) =>
    requestJson<ReadinessResponse>('/v1/readyz', { skipAuth: true, signal }),

  // Metrics & Audit
  metrics: (overrideToken?: string, signal?: AbortSignal) =>
    requestJson<MetricsSnapshot>('/v1/metrics', { overrideToken, signal }),
  prometheusText: (signal?: AbortSignal) => requestText('/metrics', { signal }),
  listAudit: (
    params: {
      limit?: number;
      sandbox_id?: string;
      node_id?: string;
      kind?: string;
      before_ts?: string;
    },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams();
    if (params.limit) qs.set('limit', String(params.limit));
    if (params.sandbox_id) qs.set('sandbox_id', params.sandbox_id);
    if (params.node_id) qs.set('node_id', params.node_id);
    if (params.kind) qs.set('kind', params.kind);
    if (params.before_ts) qs.set('before_ts', params.before_ts);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<AuditListResponse>(`/v1/audit${suffix}`, { signal });
  },

  // Nodes
  listNodes: (signal?: AbortSignal) => requestJson<NodeRecord[]>('/v1/nodes', { signal }),
  drainNode: (id: string) =>
    requestJson<NodeRecord>(`/v1/nodes/${encodeURIComponent(id)}/drain`, { method: 'POST' }),
  uncordonNode: (id: string) =>
    requestJson<NodeRecord>(`/v1/nodes/${encodeURIComponent(id)}/uncordon`, { method: 'POST' }),

  // Images
  listImages: (signal?: AbortSignal) => requestJson<ImageManifest[]>('/v1/images', { signal }),
  pullImage: (req: PullImageRequest) =>
    requestJson<ImageManifest>('/v1/images/pull', { method: 'POST', body: req }),
  deleteImage: (name: string, force = false) =>
    requestJson<{ ok: boolean; deleted: string }>(
      `/v1/images/${encodeURIComponent(name)}${force ? '?force=true' : ''}`,
      { method: 'DELETE' },
    ),
  async pullImageStream(
    req: PullImageRequest,
    onEvent: (ev: ImagePullStreamEvent) => void,
    signal?: AbortSignal,
  ): Promise<void> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/x-ndjson',
    };
    if (activeToken) {
      headers['Authorization'] = `Bearer ${activeToken}`;
    }
    const resp = await fetch('/v1/images/pull/stream', {
      method: 'POST',
      headers,
      body: JSON.stringify(req),
      signal,
    });
    if (!resp.ok) {
      const err = await parseErrorResponse(resp);
      if (resp.status === 401) onUnauthorizedHandler?.();
      throw err;
    }
    if (!resp.body) {
      throw new ApiError(500, 'STREAM_UNSUPPORTED', 'Browser returned empty stream body');
    }
    await readNdjsonStream<ImagePullStreamEvent>(resp.body, onEvent, signal);
  },

  // Profiles
  listProfiles: (signal?: AbortSignal) =>
    requestJson<SandboxProfile[]>('/v1/profiles', { signal }),
  getProfile: (name: string) =>
    requestJson<SandboxProfile>(`/v1/profiles/${encodeURIComponent(name)}`),
  upsertProfile: (profile: SandboxProfile) =>
    requestJson<SandboxProfile>('/v1/profiles', { method: 'POST', body: profile }),
  deleteProfile: (name: string) =>
    requestJson<{ ok: boolean }>(`/v1/profiles/${encodeURIComponent(name)}`, { method: 'DELETE' }),

  // Sandbox Types
  listTypes: (signal?: AbortSignal) => requestJson<SandboxType[]>('/v1/types', { signal }),
  listTypePresets: (profile?: string, signal?: AbortSignal) =>
    requestJson<SandboxTypePreset[]>(
      `/v1/types/presets${profile ? `?profile=${encodeURIComponent(profile)}` : ''}`,
      { signal },
    ),
  upsertType: (st: SandboxType) =>
    requestJson<SandboxType>('/v1/types', { method: 'POST', body: st }),
  deleteType: (name: string, force = false) =>
    requestJson<{ ok: boolean }>(
      `/v1/types/${encodeURIComponent(name)}${force ? '?force=true' : ''}`,
      { method: 'DELETE' },
    ),

  // Sandboxes
  listSandboxes: (signal?: AbortSignal) =>
    requestJson<SandboxInstance[]>('/v1/sandboxes', { signal }),
  getSandbox: (id: string, signal?: AbortSignal) =>
    requestJson<SandboxInstance>(`/v1/sandboxes/${encodeURIComponent(id)}`, { signal }),
  createSandbox: (req: CreateSandboxRequest, idempotencyKey?: string) =>
    requestJson<SandboxInstance>('/v1/sandboxes', {
      method: 'POST',
      body: req,
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined,
    }),
  updateSandbox: (id: string, idle_ttl_secs: number) =>
    requestJson<SandboxInstance>(`/v1/sandboxes/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: { idle_ttl_secs },
    }),
  startSandbox: (id: string, target_node?: string, require_linux_exec = false) =>
    requestJson<SandboxInstance>(`/v1/sandboxes/${encodeURIComponent(id)}/start`, {
      method: 'POST',
      body: {
        ...(target_node ? { target_node } : {}),
        require_linux_exec,
      },
    }),
  checkpointSandbox: (id: string) =>
    requestJson<{ sync_revision?: number }>(`/v1/sandboxes/${encodeURIComponent(id)}/checkpoint`, {
      method: 'POST',
    }),
  shutdownSandbox: (id: string, req: ShutdownSandboxRequest) =>
    requestJson<SandboxInstance>(`/v1/sandboxes/${encodeURIComponent(id)}/shutdown`, {
      method: 'POST',
      body: req,
    }),
  deleteSandbox: (id: string, keepRemote = false) =>
    requestJson<SandboxInstance>(
      `/v1/sandboxes/${encodeURIComponent(id)}${keepRemote ? '?keep_remote=true' : ''}`,
      { method: 'DELETE' },
    ),
  migrateSandbox: (id: string, target_node?: string, grace_ms = 5000) =>
    requestJson<SandboxInstance>(`/v1/sandboxes/${encodeURIComponent(id)}/migrate`, {
      method: 'POST',
      body: { target_node: target_node || null, grace_ms },
    }),
  forkSandbox: (id: string, req: ForkSandboxRequest, idempotencyKey?: string) =>
    requestJson<SandboxInstance>(`/v1/sandboxes/${encodeURIComponent(id)}/fork`, {
      method: 'POST',
      body: req,
      headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined,
    }),
  issueLeaseTicket: (id: string, ttl_secs: number) =>
    requestJson<LeaseTicketResponse>(`/v1/sandboxes/${encodeURIComponent(id)}/lease-ticket`, {
      method: 'POST',
      body: { ttl_secs },
    }),

  // Execs
  listExecs: (id: string, signal?: AbortSignal) =>
    requestJson<ActiveExecInfo[]>(`/v1/sandboxes/${encodeURIComponent(id)}/execs`, { signal }),
  killExec: (id: string, execId: string) =>
    requestJson<{ ok: boolean; exec_id: string; killed: boolean }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/execs/${encodeURIComponent(execId)}/kill`,
      { method: 'POST' },
    ),
  async execStream(
    id: string,
    req: ExecRequest,
    onEvent: (ev: ExecStreamEvent) => void,
    signal?: AbortSignal,
  ): Promise<void> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/x-ndjson',
    };
    if (activeToken) {
      headers['Authorization'] = `Bearer ${activeToken}`;
    }
    const resp = await fetch(`/v1/sandboxes/${encodeURIComponent(id)}/exec/stream`, {
      method: 'POST',
      headers,
      body: JSON.stringify(req),
      signal,
    });
    if (!resp.ok) {
      const err = await parseErrorResponse(resp);
      if (resp.status === 401) onUnauthorizedHandler?.();
      throw err;
    }
    if (!resp.body) {
      throw new ApiError(500, 'STREAM_UNSUPPORTED', 'Browser returned empty stream body');
    }
    await readNdjsonStream<ExecStreamEvent>(resp.body, onEvent, signal);
  },

  // Workspace FS
  fsList: (id: string, path = '/workspace', auto_wake = true, signal?: AbortSignal) =>
    requestJson<FsEntryInfo[]>(`/v1/sandboxes/${encodeURIComponent(id)}/fs/list`, {
      method: 'POST',
      body: { path, auto_wake },
      signal,
    }),
  fsRead: (
    id: string,
    path: string,
    max_bytes = 2 * 1024 * 1024,
    auto_wake = true,
    signal?: AbortSignal,
  ) =>
    requestJson<FsReadOutput>(`/v1/sandboxes/${encodeURIComponent(id)}/fs/read`, {
      method: 'POST',
      body: { path, max_bytes, auto_wake },
      signal,
    }),
  fsWrite: (
    id: string,
    path: string,
    content: string,
    append = false,
    auto_wake = true,
    encoding: 'utf-8' | 'base64' = 'utf-8',
  ) =>
    requestJson<FsWriteOutput>(`/v1/sandboxes/${encodeURIComponent(id)}/fs/write`, {
      method: 'POST',
      body: { path, content, encoding, append, auto_wake },
    }),
  fsPatch: (id: string, req: FsPatchRequest) =>
    requestJson<FsPatchOutput>(`/v1/sandboxes/${encodeURIComponent(id)}/fs/patch`, {
      method: 'POST',
      body: req,
    }),
  fsGlob: (
    id: string,
    pattern: string,
    opts?: { base_path?: string; include_dirs?: boolean; max_results?: number },
  ) =>
    requestJson<FsGlobOutput>(`/v1/sandboxes/${encodeURIComponent(id)}/fs/glob`, {
      method: 'POST',
      body: { pattern, auto_wake: true, ...opts },
    }),
  fsGrep: (
    id: string,
    pattern: string,
    opts?: {
      fixed_strings?: boolean;
      case_insensitive?: boolean;
      base_path?: string;
      glob?: string;
      max_matches?: number;
    },
    signal?: AbortSignal,
  ) =>
    requestJson<FsGrepOutput>(`/v1/sandboxes/${encodeURIComponent(id)}/fs/grep`, {
      method: 'POST',
      body: { pattern, auto_wake: true, ...opts },
      signal,
    }),
  // Persistent Sessions
  listSessions: async (id: string, signal?: AbortSignal): Promise<SessionInfo[]> => {
    const res = await requestJson<{ sessions?: SessionInfo[] } | SessionInfo[]>(
      `/v1/sandboxes/${encodeURIComponent(id)}/sessions`,
      { signal },
    );
    return Array.isArray(res) ? res : (res.sessions ?? []);
  },
  createSession: (
    id: string,
    req: { kind: SessionKind; workdir?: string; idle_timeout_secs?: number },
  ) =>
    requestJson<SessionInfo>(`/v1/sandboxes/${encodeURIComponent(id)}/sessions`, {
      method: 'POST',
      body: { workdir: '/workspace', auto_wake: true, ...req },
    }),
  execSession: (
    id: string,
    sessionId: string,
    req: { code: string; timeout_ms?: number; auto_attach_images?: boolean },
  ) =>
    requestJson<SessionExecResponse>(
      `/v1/sandboxes/${encodeURIComponent(id)}/sessions/${encodeURIComponent(sessionId)}/exec`,
      { method: 'POST', body: { auto_wake: true, ...req } },
    ),
  interruptSession: (id: string, sessionId: string) =>
    requestJson<{ ok: boolean; interrupted: boolean }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/sessions/${encodeURIComponent(sessionId)}/interrupt`,
      { method: 'POST' },
    ),
  closeSession: (id: string, sessionId: string) =>
    requestJson<{ ok: boolean; closed: boolean }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/sessions/${encodeURIComponent(sessionId)}`,
      { method: 'DELETE' },
    ),
  // Managed Background Services
  listServices: async (id: string, signal?: AbortSignal): Promise<ServiceInfo[]> => {
    const res = await requestJson<{ services?: ServiceInfo[] } | ServiceInfo[]>(
      `/v1/sandboxes/${encodeURIComponent(id)}/services`,
      { signal },
    );
    return Array.isArray(res) ? res : (res.services ?? []);
  },
  startService: (
    id: string,
    req: {
      name: string;
      command: string[];
      workdir?: string;
      ready_regex?: string;
      wait_ready_ms?: number;
    },
  ) =>
    requestJson<ServiceInfo>(`/v1/sandboxes/${encodeURIComponent(id)}/services`, {
      method: 'POST',
      body: { workdir: '/workspace', auto_wake: true, ...req },
    }),
  getServiceLogs: (
    id: string,
    name: string,
    opts?: { tail?: number; since_seq?: number },
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams({ auto_wake: 'true' });
    if (opts?.tail !== undefined) qs.set('tail', String(opts.tail));
    if (opts?.since_seq !== undefined) qs.set('since_seq', String(opts.since_seq));
    return requestJson<ServiceLogsResponse>(
      `/v1/sandboxes/${encodeURIComponent(id)}/services/${encodeURIComponent(name)}/logs?${qs.toString()}`,
      { signal },
    );
  },
  stopService: (id: string, name: string) =>
    requestJson<{ ok: boolean; stopped: boolean }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/services/${encodeURIComponent(name)}`,
      { method: 'DELETE' },
    ),
  fsDelete: (id: string, path: string, recursive = false, auto_wake = true) =>
    requestJson<{ removed: boolean }>(`/v1/sandboxes/${encodeURIComponent(id)}/fs/delete`, {
      method: 'POST',
      body: { path, recursive, auto_wake },
    }),
  fsMkdir: (id: string, path: string, auto_wake = true) =>
    requestJson<{ created_dir: string }>(`/v1/sandboxes/${encodeURIComponent(id)}/fs/mkdir`, {
      method: 'POST',
      body: { path, auto_wake },
    }),

  // Snapshots (Admin-only)
  listSnapshots: (id: string, auto_wake = true, signal?: AbortSignal) =>
    requestJson<{ snapshots: SnapshotMeta[] }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/snapshots?auto_wake=${auto_wake}`,
      { signal },
    ),
  createSnapshot: (id: string, name: string, auto_wake = true) =>
    requestJson<SnapshotMeta>(`/v1/sandboxes/${encodeURIComponent(id)}/snapshots`, {
      method: 'POST',
      body: { name, auto_wake },
    }),
  restoreSnapshot: (id: string, snapName: string, auto_wake = true) =>
    requestJson<SnapshotMeta>(
      `/v1/sandboxes/${encodeURIComponent(id)}/snapshots/${encodeURIComponent(snapName)}/restore?auto_wake=${auto_wake}`,
      { method: 'POST' },
    ),
  deleteSnapshot: (id: string, snapName: string, auto_wake = true) =>
    requestJson<{ ok: boolean; deleted: string }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/snapshots/${encodeURIComponent(snapName)}?auto_wake=${auto_wake}`,
      { method: 'DELETE' },
    ),

  // NetGateway Event Log (Admin-only)
  listNetEvents: (
    id: string,
    params: { limit?: number; action?: 'all' | 'allow' | 'block'; auto_wake?: boolean } = {},
    signal?: AbortSignal,
  ) => {
    const qs = new URLSearchParams();
    if (params.limit) qs.set('limit', String(params.limit));
    if (params.action && params.action !== 'all') qs.set('action', params.action);
    if (params.auto_wake !== undefined) qs.set('auto_wake', String(params.auto_wake));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<{ events: SandboxNetEventRecord[] }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/net-events${suffix}`,
      { signal },
    );
  },

  // Interactive PTY Ticket (Admin-only)
  issuePtyTicket: (id: string, auto_wake = true, ttl_secs = 30, signal?: AbortSignal) =>
    requestJson<PtyTicketResponse>(`/v1/sandboxes/${encodeURIComponent(id)}/pty/ticket`, {
      method: 'POST',
      body: { auto_wake, ttl_secs },
      signal,
    }),

  // MCP Streamable HTTP JSON-RPC helper (works with /mcp or /mcp/sandboxes/{id})
  async mcpRpc(
    endpoint: string,
    method: string,
    params: Record<string, unknown> = {},
    mcpTokenOverride?: string,
    rpcIdOverride?: string | number,
    signal?: AbortSignal,
  ): Promise<McpRpcOutcome> {
    const started = performance.now();
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    };
    const tok =
      mcpTokenOverride && mcpTokenOverride.trim().length > 0
        ? mcpTokenOverride.trim()
        : activeToken;
    if (tok) {
      headers['Authorization'] = `Bearer ${tok}`;
    }
    const rpcBody = {
      jsonrpc: '2.0',
      id: rpcIdOverride ?? Date.now(),
      method,
      params,
    };
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify(rpcBody),
      signal,
    });
    const latencyMs = Math.round(performance.now() - started);
    const requestId = resp.headers.get('x-request-id') ?? undefined;
    if (!resp.ok) {
      throw await parseErrorResponse(resp);
    }
    const raw = (await resp.json()) as Record<string, unknown>;
    return {
      endpoint,
      method,
      latencyMs,
      requestId,
      raw,
      result: (raw.result as Record<string, unknown> | undefined) ?? undefined,
      rpcError: raw.error as McpRpcOutcome['rpcError'],
    };
  },
  async mcpNotify(
    endpoint: string,
    method: string,
    params: Record<string, unknown> = {},
    mcpTokenOverride?: string,
  ): Promise<void> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    const tok =
      mcpTokenOverride && mcpTokenOverride.trim().length > 0
        ? mcpTokenOverride.trim()
        : activeToken;
    if (tok) {
      headers['Authorization'] = `Bearer ${tok}`;
    }
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({ jsonrpc: '2.0', method, params }),
    });
    if (!resp.ok) {
      throw await parseErrorResponse(resp);
    }
  },

  // SQLite
  dbSchema: (id: string, db_path?: string, auto_wake = true) =>
    requestJson<DbSchemaOutput>(`/v1/sandboxes/${encodeURIComponent(id)}/db/schema`, {
      method: 'POST',
      body: { ...(db_path ? { db_path } : {}), auto_wake },
    }),
  dbQuery: (
    id: string,
    sql: string,
    params?: unknown,
    db_path?: string,
    max_rows = 200,
    auto_wake = true,
  ) =>
    requestJson<DbQueryOutput>(`/v1/sandboxes/${encodeURIComponent(id)}/db/query`, {
      method: 'POST',
      body: {
        sql,
        ...(params !== undefined ? { params } : {}),
        ...(db_path ? { db_path } : {}),
        max_rows,
        auto_wake,
      },
    }),
  dbExec: (id: string, sql: string, params?: unknown, db_path?: string, auto_wake = true) =>
    requestJson<DbExecOutput>(`/v1/sandboxes/${encodeURIComponent(id)}/db/exec`, {
      method: 'POST',
      body: {
        sql,
        ...(params !== undefined ? { params } : {}),
        ...(db_path ? { db_path } : {}),
        auto_wake,
      },
    }),

  // Keychain (Admin-only)
  keychainList: (id: string, db_path?: string) => {
    const qs = new URLSearchParams();
    if (db_path) qs.set('db_path', db_path);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestJson<{ keys: KeychainMeta[] }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/keychain${suffix}`,
    );
  },
  keychainGet: (id: string, key: string, db_path?: string) => {
    const qs = new URLSearchParams();
    if (db_path) qs.set('db_path', db_path);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    const encodedKey = key.split('/').map(encodeURIComponent).join('/');
    return requestJson<KeychainEntry>(
      `/v1/sandboxes/${encodeURIComponent(id)}/keychain/${encodedKey}${suffix}`,
    );
  },
  keychainSet: (id: string, key: string, value: string, db_path?: string) => {
    const encodedKey = key.split('/').map(encodeURIComponent).join('/');
    return requestJson<KeychainMeta>(
      `/v1/sandboxes/${encodeURIComponent(id)}/keychain/${encodedKey}`,
      {
        method: 'PUT',
        body: { value, ...(db_path ? { db_path } : {}), auto_wake: true },
      },
    );
  },
  keychainDelete: (id: string, key: string, db_path?: string) => {
    const qs = new URLSearchParams();
    if (db_path) qs.set('db_path', db_path);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    const encodedKey = key.split('/').map(encodeURIComponent).join('/');
    return requestJson<{ key: string; deleted: boolean }>(
      `/v1/sandboxes/${encodeURIComponent(id)}/keychain/${encodedKey}${suffix}`,
      { method: 'DELETE' },
    );
  },
};
