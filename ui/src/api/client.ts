import { readNdjsonStream } from './stream.ts';
import type {
  ActiveExecInfo, AuditListResponse, AuditOutcome, AuthMeResponse, CreateSandboxRequest, DbExecOutput, DbQueryOutput,
  DbSchemaOutput, ExecRequest, ExecStreamEvent, ForkSandboxRequest, FsEntryInfo, FsGlobOutput,
  FsGrepOutput, FsPatchOutput, FsPatchRequest, FsReadOutput, FsWriteOutput, ImageManifest,
  ImagePullStreamEvent, KeychainEntry, KeychainMeta, KeychainSetPayload, LeaseTicketResponse, LogoutResponse, McpRpcOutcome,
  MetricsSnapshot, NodeRecord, PtyTicketResponse, PullImageRequest, ReadinessResponse,
  SandboxInstance, SandboxNetEventRecord, SandboxProfile, SandboxType, SandboxTypePreset,
  ServiceInfo, ServiceLogsResponse, SessionExecResponse, SessionInfo, SessionKind,
  ShutdownSandboxRequest, SnapshotMeta, UiBootstrapResponse,
} from './types.ts';

export const CSRF_HEADER_NAME = 'X-Rsandbox-Csrf';

const OIDC_ERROR_KEY_MAP: Record<string, string> = {
  oidc_disabled: 'login.err.oidcDisabled',
  provider_error: 'login.err.providerError',
  state_invalid: 'login.err.stateInvalid',
  token_exchange_failed: 'login.err.tokenExchangeFailed',
  id_token_invalid: 'login.err.idTokenInvalid',
  role_denied: 'login.err.roleDenied',
};

export function mapOidcErrorKey(code: string | null | undefined): string | null {
  const clean = code?.trim();
  if (!clean) return null;
  return OIDC_ERROR_KEY_MAP[clean] ?? 'login.err.unknown';
}

export function sanitizeReturnToPath(pathname: string, search = ''): string {
  const combined = `${pathname}${search}`;
  if (!combined || combined.length > 512 || combined.startsWith('//') || combined.includes('\\')) return '/ui/';
  if (combined === '/ui') return '/ui/';
  return combined.startsWith('/ui/') ? combined : '/ui/';
}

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

export const isAbortError = (err: unknown): boolean =>
  err instanceof DOMException ? err.name === 'AbortError' : err instanceof Error && err.name === 'AbortError';

/** Returns true only for transport/network/gateway errors that indicate the controller is unreachable. */
export function isReachabilityError(err: unknown): boolean {
  if (isAbortError(err)) return false;
  if (err instanceof ApiError) {
    return err.status === 0 || err.status === 502 || err.status === 503 || err.status === 504;
  }
  return true;
}

export function describeError(err: unknown): string {
  if (err instanceof ApiError) return `${err.message} (${err.code})`;
  if (err instanceof TypeError) return 'Network error: unable to reach rsandboxd controller (Failed to fetch)';
  return err instanceof Error ? err.message : String(err);
}

let activeToken: string | null = null;
let onUnauthorizedHandler: (() => void) | null = null;
export const setApiToken = (t: string | null) => { activeToken = t?.trim() || null; };
export const getApiToken = (): string | null => activeToken;
export const setOnUnauthorized = (fn: (() => void) | null) => { onUnauthorizedHandler = fn; };

const FORBIDDEN_SEG_RE = /[/\\?#%\x00-\x1f\x7f]/;
const KEYCHAIN_SEG_RE = /^[A-Za-z0-9._:-]+$/;

export function validatePathSegment(value: string, label = 'path segment'): string {
  if (typeof value !== 'string' || value.length === 0) {
    throw new ApiError(400, 'INVALID_ARGUMENT', `Invalid ${label}: must be a non-empty string`);
  }
  if (value === '.' || value === '..') {
    throw new ApiError(400, 'INVALID_ARGUMENT', `Invalid ${label} '${value}': dot path segments are not allowed`);
  }
  if (FORBIDDEN_SEG_RE.test(value)) {
    throw new ApiError(400, 'INVALID_ARGUMENT', `Invalid ${label} '${value}': contains forbidden path or control character`);
  }
  return value;
}

export const encodePathSegment = (value: string, label = 'path segment'): string =>
  encodeURIComponent(validatePathSegment(value, label));

export function validateKeychainKey(key: string): string {
  if (typeof key !== 'string') {
    throw new ApiError(400, 'INVALID_ARGUMENT', 'Invalid keychain key: must be a string');
  }
  if (key !== key.trim()) {
    throw new ApiError(400, 'INVALID_ARGUMENT', `Invalid keychain key '${key}': leading or trailing whitespace is not allowed`);
  }
  if (key.length > 256) {
    throw new ApiError(400, 'INVALID_ARGUMENT', 'Invalid keychain key: exceeds maximum length');
  }
  const norm = key.replace(/^\/+/, '');
  if (!norm || norm.length > 128) {
    throw new ApiError(400, 'INVALID_ARGUMENT', 'Invalid keychain key: must be 1..=128 characters');
  }
  if (norm.includes('..') || norm.endsWith('/')) {
    throw new ApiError(400, 'INVALID_ARGUMENT', `Invalid keychain key '${key}': cannot contain '..' or trailing '/'`);
  }
  const segs = norm.split('/');
  for (const seg of segs) {
    if (!seg || seg === '.' || seg === '..') {
      throw new ApiError(400, 'INVALID_ARGUMENT', `Invalid keychain key '${key}': empty or dot segments are not allowed`);
    }
    if (!KEYCHAIN_SEG_RE.test(seg)) {
      throw new ApiError(400, 'INVALID_ARGUMENT', `Invalid keychain key '${key}': only ASCII alphanumeric and . _ - / : are allowed`);
    }
  }
  return norm;
}

export const encodeKeychainKey = (key: string): string =>
  validateKeychainKey(key).split('/').map(encodeURIComponent).join('/');

export const qs = (params: Record<string, string | number | boolean | undefined | null>): string => {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : '';
};

export const sbx = (id: string, p = ''): string => `/v1/sandboxes/${encodePathSegment(id, 'sandbox_id')}${p}`;

export const keychainPath = (id: string, key: string, db_path?: string, raw_ref?: boolean): string =>
  sbx(id, `/keychain/${encodeKeychainKey(key)}${qs({ db_path, raw_ref: raw_ref ? 'true' : undefined })}`);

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
  } catch { /* fallback */ }
  return new ApiError(resp.status, code, message, reqId);
}

interface RequestOpts {
  method?: string; body?: unknown; headers?: Record<string, string>;
  skipAuth?: boolean; overrideToken?: string; suppressUnauthorizedLogout?: boolean;
  signal?: AbortSignal; timeoutMs?: number;
}

const sleep = (ms: number, signal?: AbortSignal) => new Promise<void>((resolve, reject) => {
  if (signal?.aborted) return reject(new DOMException('Aborted', 'AbortError'));
  const onAbort = () => { clearTimeout(t); reject(new DOMException('Aborted', 'AbortError')); };
  const t = setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve(); }, ms);
  signal?.addEventListener('abort', onAbort, { once: true });
});

async function rawFetchConsume<T>(
  path: string,
  opts: RequestOpts,
  consume: (resp: Response, signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const method = (opts.method ?? 'GET').toUpperCase();
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    headers[CSRF_HEADER_NAME] = '1';
  }
  const tok = opts.overrideToken !== undefined ? (opts.overrideToken.trim() || null) : activeToken;
  if (!opts.skipAuth && tok) headers['Authorization'] = `Bearer ${tok}`;
  let body: string | undefined;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }

  const maxAttempts = method === 'GET' ? 2 : 1;
  const timeoutMs = opts.timeoutMs ?? (method === 'GET' ? 15_000 : undefined);
  let lastErr: unknown;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    if (opts.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
    const controller = new AbortController();
    const onCallerAbort = () => controller.abort();
    opts.signal?.addEventListener('abort', onCallerAbort, { once: true });
    let timedOut = false;
    const tid = timeoutMs && timeoutMs > 0
      ? setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs)
      : null;
    let headersReceived = false;
    try {
      const resp = await fetch(path, { method, headers, body, credentials: 'same-origin', signal: controller.signal });
      headersReceived = true;
      if (!resp.ok) {
        const err = await parseErrorResponse(resp);
        if (resp.status === 401 && opts.overrideToken === undefined && !opts.skipAuth && !opts.suppressUnauthorizedLogout) {
          onUnauthorizedHandler?.();
        }
        throw err;
      }
      const result = await consume(resp, controller.signal);
      if (timedOut) throw new ApiError(504, 'CLIENT_TIMEOUT', `Request timed out after ${timeoutMs}ms`);
      if (opts.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
      return result;
    } catch (err) {
      if (err instanceof ApiError) throw err;
      lastErr = timedOut ? new ApiError(504, 'CLIENT_TIMEOUT', `Request timed out after ${timeoutMs}ms`) : err;
      if ((opts.signal?.aborted || isAbortError(err)) && !timedOut) throw err;
      if (!headersReceived && attempt < maxAttempts && err instanceof TypeError) { await sleep(150, opts.signal); continue; }
      throw lastErr;
    } finally {
      if (tid !== null) clearTimeout(tid);
      opts.signal?.removeEventListener('abort', onCallerAbort);
    }
  }
  throw lastErr;
}

async function requestJson<T>(path: string, opts: RequestOpts = {}): Promise<T> {
  return rawFetchConsume(
    path,
    { ...opts, headers: { Accept: 'application/json', ...(opts.headers ?? {}) } },
    async (resp) => (resp.status === 204 ? (undefined as T) : ((await resp.json()) as T)),
  );
}

async function requestText(path: string, opts: RequestOpts = {}): Promise<string> {
  return rawFetchConsume(path, opts, (resp) => resp.text());
}

async function requestNdjson<T>(path: string, body: unknown, onEvent: (ev: T) => void, signal?: AbortSignal): Promise<void> {
  await rawFetchConsume(
    path,
    { method: 'POST', body, headers: { Accept: 'application/x-ndjson' }, signal, timeoutMs: 0 },
    async (resp, reqSignal) => {
      if (!resp.body) throw new ApiError(500, 'STREAM_UNSUPPORTED', 'Browser returned empty stream body');
      await readNdjsonStream<T>(resp.body, onEvent, reqSignal);
    },
  );
}

/** Parses MCP response: JSON directly, or extracts JSON-RPC message if server replies text/event-stream. */
export async function parseMcpResponse(resp: Response): Promise<Record<string, unknown>> {
  const isObj = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
  if (!(resp.headers.get('content-type') ?? '').toLowerCase().includes('text/event-stream')) {
    const parsed: unknown = await resp.json();
    if (!isObj(parsed)) {
      throw new ApiError(resp.status, 'INVALID_MCP_RESPONSE', 'Expected a JSON-RPC object response');
    }
    return parsed;
  }
  const text = await resp.text();
  let lastJson: Record<string, unknown> | null = null;
  for (const block of text.split(/\r?\n\r?\n/)) {
    const data = block.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart()).join('\n').trim();
    if (!data || data === '[DONE]') continue;
    try {
      const parsed: unknown = JSON.parse(data);
      if (!isObj(parsed)) continue;
      if ('result' in parsed || 'error' in parsed) return parsed;
      lastJson = parsed;
    } catch { /* ignore non-json SSE data */ }
  }
  if (lastJson) return lastJson;
  throw new ApiError(resp.status, 'INVALID_MCP_SSE', 'No JSON-RPC payload found in text/event-stream response');
}

const post = <T>(path: string, body?: unknown, opts?: RequestOpts) => requestJson<T>(path, { ...opts, method: 'POST', body });
const del = <T>(path: string) => requestJson<T>(path, { method: 'DELETE' });
const seg = encodePathSegment;

export const api = {
  // Public probes & Auth
  bootstrap: (signal?: AbortSignal) => requestJson<UiBootstrapResponse>('/v1/ui/bootstrap', { skipAuth: true, signal }),
  readyz: (signal?: AbortSignal) => requestJson<ReadinessResponse>('/v1/readyz', { skipAuth: true, signal }),
  authMe: (overrideToken?: string, signal?: AbortSignal) => requestJson<AuthMeResponse>('/v1/auth/me', { overrideToken, signal }),
  logout: () => post<LogoutResponse>('/v1/auth/logout'),

  // Metrics & Audit
  metrics: (overrideToken?: string, signal?: AbortSignal) => requestJson<MetricsSnapshot>('/v1/metrics', { overrideToken, signal }),
  prometheusText: (signal?: AbortSignal) => requestText('/metrics', { signal }),
  listAudit: (p: { limit?: number; sandbox_id?: string; node_id?: string; kind?: string; action?: string; actor?: string; outcome?: AuditOutcome; since_ts?: string; before_ts?: string }, signal?: AbortSignal) =>
    requestJson<AuditListResponse>(`/v1/audit${qs({ ...p, limit: p.limit || undefined })}`, { signal }),

  // Nodes
  listNodes: (signal?: AbortSignal) => requestJson<NodeRecord[]>('/v1/nodes', { signal }),
  drainNode: (id: string) => post<NodeRecord>(`/v1/nodes/${seg(id, 'node_id')}/drain`),
  uncordonNode: (id: string) => post<NodeRecord>(`/v1/nodes/${seg(id, 'node_id')}/uncordon`),

  // Images
  listImages: (signal?: AbortSignal) => requestJson<ImageManifest[]>('/v1/images', { signal }),
  pullImage: (req: PullImageRequest) => post<ImageManifest>('/v1/images/pull', req),
  deleteImage: (name: string, force = false) => del<{ ok: boolean; deleted: string }>(`/v1/images/${seg(name, 'image_name')}${qs({ force: force || undefined })}`),
  pullImageStream: (req: PullImageRequest, onEvent: (ev: ImagePullStreamEvent) => void, signal?: AbortSignal) =>
    requestNdjson<ImagePullStreamEvent>('/v1/images/pull/stream', req, onEvent, signal),

  // Profiles
  listProfiles: (signal?: AbortSignal) => requestJson<SandboxProfile[]>('/v1/profiles', { signal }),
  getProfile: (name: string) => requestJson<SandboxProfile>(`/v1/profiles/${seg(name, 'profile_name')}`),
  upsertProfile: (profile: SandboxProfile) => post<SandboxProfile>('/v1/profiles', profile),
  deleteProfile: (name: string) => del<{ ok: boolean }>(`/v1/profiles/${seg(name, 'profile_name')}`),

  // Sandbox Types
  listTypes: (signal?: AbortSignal) => requestJson<SandboxType[]>('/v1/types', { signal }),
  listTypePresets: (profile?: string, signal?: AbortSignal) =>
    requestJson<SandboxTypePreset[]>(`/v1/types/presets${qs({ profile })}`, { signal }),
  upsertType: (st: SandboxType) => post<SandboxType>('/v1/types', st),
  deleteType: (name: string, force = false) => del<{ ok: boolean }>(`/v1/types/${seg(name, 'type_name')}${qs({ force: force || undefined })}`),

  // Sandboxes
  listSandboxes: (signal?: AbortSignal) => requestJson<SandboxInstance[]>('/v1/sandboxes', { signal }),
  getSandbox: (id: string, signal?: AbortSignal) => requestJson<SandboxInstance>(sbx(id), { signal }),
  createSandbox: (req: CreateSandboxRequest, idempotencyKey?: string) =>
    post<SandboxInstance>('/v1/sandboxes', req, { headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined }),
  updateSandbox: (id: string, idle_ttl_secs: number) =>
    requestJson<SandboxInstance>(sbx(id), { method: 'PATCH', body: { idle_ttl_secs } }),
  startSandbox: (id: string, target_node?: string, require_linux_exec = false) =>
    post<SandboxInstance>(sbx(id, '/start'), { ...(target_node ? { target_node } : {}), require_linux_exec }),
  checkpointSandbox: (id: string) => post<{ sync_revision?: number }>(sbx(id, '/checkpoint')),
  shutdownSandbox: (id: string, req: ShutdownSandboxRequest) => post<SandboxInstance>(sbx(id, '/shutdown'), req),
  deleteSandbox: (id: string, keepRemote = false) =>
    del<SandboxInstance>(sbx(id, qs({ keep_remote: keepRemote || undefined }))),
  migrateSandbox: (id: string, target_node?: string, grace_ms = 5000) =>
    post<SandboxInstance>(sbx(id, '/migrate'), { target_node: target_node || null, grace_ms }),
  forkSandbox: (id: string, req: ForkSandboxRequest, idempotencyKey?: string) =>
    post<SandboxInstance>(sbx(id, '/fork'), req, { headers: idempotencyKey ? { 'Idempotency-Key': idempotencyKey } : undefined }),
  issueLeaseTicket: (id: string, ttl_secs: number, signal?: AbortSignal) => post<LeaseTicketResponse>(sbx(id, '/lease-ticket'), { ttl_secs }, { signal }),

  // Execs
  listExecs: (id: string, signal?: AbortSignal) => requestJson<ActiveExecInfo[]>(sbx(id, '/execs'), { signal }),
  killExec: (id: string, execId: string) => post<{ ok: boolean; exec_id: string; killed: boolean }>(sbx(id, `/execs/${seg(execId, 'exec_id')}/kill`)),
  execStream: (id: string, req: ExecRequest, onEvent: (ev: ExecStreamEvent) => void, signal?: AbortSignal) =>
    requestNdjson<ExecStreamEvent>(sbx(id, '/exec/stream'), req, onEvent, signal),

  // Workspace FS
  fsList: (id: string, path = '/workspace', auto_wake = true, signal?: AbortSignal) =>
    post<FsEntryInfo[]>(sbx(id, '/fs/list'), { path, auto_wake }, { signal }),
  fsRead: (id: string, path: string, max_bytes = 2 * 1024 * 1024, auto_wake = true, signal?: AbortSignal) =>
    post<FsReadOutput>(sbx(id, '/fs/read'), { path, max_bytes, auto_wake }, { signal }),
  fsDownload: async (id: string, path: string, auto_wake = true, signal?: AbortSignal): Promise<{ blob: Blob; path: string; size: number }> =>
    rawFetchConsume(
      sbx(id, '/fs/download'),
      {
        method: 'POST',
        body: { path, auto_wake },
        headers: { Accept: 'application/octet-stream' },
        signal,
        timeoutMs: 0,
      },
      async (resp) => {
        const blob = await resp.blob();
        const resolvedPath = resp.headers.get('x-rsandbox-file-path') || path;
        const rawLen = resp.headers.get('content-length');
        const size = rawLen !== null && /^\d+$/.test(rawLen) ? Number(rawLen) : blob.size;
        return { blob, path: resolvedPath, size };
      },
    ),
  fsWrite: (id: string, path: string, content: string, append = false, auto_wake = true, encoding: 'utf-8' | 'base64' = 'utf-8', create_new = false) =>
    post<FsWriteOutput>(sbx(id, '/fs/write'), {
      path,
      content,
      encoding,
      append,
      ...(create_new ? { create_new: true } : {}),
      auto_wake,
    }),
  fsPatch: (id: string, req: FsPatchRequest) => post<FsPatchOutput>(sbx(id, '/fs/patch'), req),
  fsGlob: (id: string, pattern: string, opts?: { base_path?: string; include_dirs?: boolean; max_results?: number; auto_wake?: boolean }) =>
    post<FsGlobOutput>(sbx(id, '/fs/glob'), { pattern, auto_wake: true, ...opts }),
  fsGrep: (id: string, pattern: string, opts?: { fixed_strings?: boolean; case_insensitive?: boolean; base_path?: string; glob?: string; max_matches?: number; auto_wake?: boolean }, signal?: AbortSignal) =>
    post<FsGrepOutput>(sbx(id, '/fs/grep'), { pattern, auto_wake: true, ...opts }, { signal }),
  fsDelete: (id: string, path: string, recursive = false, auto_wake = true) =>
    post<{ removed: boolean }>(sbx(id, '/fs/delete'), { path, recursive, auto_wake }),
  fsMkdir: (id: string, path: string, auto_wake = true) =>
    post<{ created_dir: string }>(sbx(id, '/fs/mkdir'), { path, auto_wake }),

  // Persistent Sessions
  listSessions: async (id: string, signal?: AbortSignal): Promise<SessionInfo[]> => {
    const res = await requestJson<{ sessions?: SessionInfo[] } | SessionInfo[]>(sbx(id, '/sessions'), { signal });
    return Array.isArray(res) ? res : (res.sessions ?? []);
  },
  createSession: (id: string, req: { kind: SessionKind; workdir?: string; idle_timeout_secs?: number }) =>
    post<SessionInfo>(sbx(id, '/sessions'), { workdir: '/workspace', auto_wake: true, ...req }),
  execSession: (id: string, sessionId: string, req: { code: string; timeout_ms?: number; auto_attach_images?: boolean }) =>
    post<SessionExecResponse>(sbx(id, `/sessions/${seg(sessionId, 'session_id')}/exec`), { auto_wake: true, ...req }),
  interruptSession: (id: string, sessionId: string) =>
    post<{ ok: boolean; interrupted: boolean }>(sbx(id, `/sessions/${seg(sessionId, 'session_id')}/interrupt`)),
  closeSession: (id: string, sessionId: string) =>
    del<{ ok: boolean; closed: boolean }>(sbx(id, `/sessions/${seg(sessionId, 'session_id')}`)),

  // Managed Background Services
  listServices: async (id: string, signal?: AbortSignal): Promise<ServiceInfo[]> => {
    const res = await requestJson<{ services?: ServiceInfo[] } | ServiceInfo[]>(sbx(id, '/services'), { signal });
    return Array.isArray(res) ? res : (res.services ?? []);
  },
  startService: (id: string, req: { name: string; command: string[]; workdir?: string; ready_regex?: string; wait_ready_ms?: number }) => {
    validatePathSegment(req.name, 'service_name');
    return post<ServiceInfo>(sbx(id, '/services'), { workdir: '/workspace', auto_wake: true, ...req });
  },
  getServiceLogs: (id: string, name: string, opts?: { tail?: number; since_seq?: number; auto_wake?: boolean }, signal?: AbortSignal) =>
    requestJson<ServiceLogsResponse>(sbx(id, `/services/${seg(name, 'service_name')}/logs${qs({ auto_wake: opts?.auto_wake ?? true, tail: opts?.tail, since_seq: opts?.since_seq })}`), { signal }),
  stopService: (id: string, name: string) => del<{ ok: boolean; stopped: boolean }>(sbx(id, `/services/${seg(name, 'service_name')}`)),

  // Snapshots, NetGateway & PTY
  listSnapshots: (id: string, auto_wake = true, signal?: AbortSignal) =>
    requestJson<{ snapshots: SnapshotMeta[] }>(sbx(id, `/snapshots${qs({ auto_wake })}`), { signal }),
  createSnapshot: (id: string, name: string, auto_wake = true) => {
    validatePathSegment(name, 'snapshot_name');
    return post<SnapshotMeta>(sbx(id, '/snapshots'), { name, auto_wake });
  },
  restoreSnapshot: (id: string, snapName: string, auto_wake = true) =>
    post<SnapshotMeta>(sbx(id, `/snapshots/${seg(snapName, 'snapshot_name')}/restore${qs({ auto_wake })}`)),
  deleteSnapshot: (id: string, snapName: string, auto_wake = true) =>
    del<{ ok: boolean; deleted: string }>(sbx(id, `/snapshots/${seg(snapName, 'snapshot_name')}${qs({ auto_wake })}`)),
  listNetEvents: (id: string, p: { limit?: number; action?: 'all' | 'allow' | 'block'; auto_wake?: boolean } = {}, signal?: AbortSignal) =>
    requestJson<{ events: SandboxNetEventRecord[] }>(
      sbx(id, `/net-events${qs({ limit: p.limit || undefined, action: p.action !== 'all' ? p.action : undefined, auto_wake: p.auto_wake })}`),
      { signal },
    ),
  issuePtyTicket: (id: string, auto_wake = true, ttl_secs = 30, signal?: AbortSignal) =>
    post<PtyTicketResponse>(sbx(id, '/pty/ticket'), { auto_wake, ttl_secs }, { signal }),

  // MCP Streamable HTTP JSON-RPC (Accept: application/json + graceful SSE fallback)
  async mcpRpc(endpoint: string, method: string, params: Record<string, unknown> = {}, mcpTokenOverride?: string, rpcIdOverride?: string | number, signal?: AbortSignal): Promise<McpRpcOutcome> {
    const started = performance.now();
    return rawFetchConsume(
      endpoint,
      {
        method: 'POST',
        headers: { Accept: 'application/json' },
        body: { jsonrpc: '2.0', id: rpcIdOverride ?? Date.now(), method, params },
        overrideToken: mcpTokenOverride,
        suppressUnauthorizedLogout: true,
        signal,
        timeoutMs: 0,
      },
      async (resp) => {
        const raw = await parseMcpResponse(resp);
        const latencyMs = Math.round(performance.now() - started);
        return {
          endpoint, method, latencyMs,
          requestId: resp.headers.get('x-request-id') ?? undefined,
          raw,
          result: (raw.result as Record<string, unknown> | undefined) ?? undefined,
          rpcError: raw.error as McpRpcOutcome['rpcError'],
        };
      },
    );
  },
  async mcpNotify(endpoint: string, method: string, params: Record<string, unknown> = {}, mcpTokenOverride?: string): Promise<void> {
    await rawFetchConsume(
      endpoint,
      {
        method: 'POST',
        body: { jsonrpc: '2.0', method, params },
        overrideToken: mcpTokenOverride,
        suppressUnauthorizedLogout: true,
        timeoutMs: 0,
      },
      async (resp) => {
        await resp.body?.cancel().catch(() => {});
      },
    );
  },

  // SQLite
  dbSchema: (id: string, db_path?: string, auto_wake = true, signal?: AbortSignal) =>
    post<DbSchemaOutput>(sbx(id, '/db/schema'), { ...(db_path ? { db_path } : {}), auto_wake }, { signal }),
  dbQuery: (id: string, sql: string, params?: unknown, db_path?: string, max_rows = 200, auto_wake = true, signal?: AbortSignal) =>
    post<DbQueryOutput>(sbx(id, '/db/query'), { sql, ...(params !== undefined ? { params } : {}), ...(db_path ? { db_path } : {}), max_rows, auto_wake }, { signal }),
  dbExec: (id: string, sql: string, params?: unknown, db_path?: string, auto_wake = true, signal?: AbortSignal) =>
    post<DbExecOutput>(sbx(id, '/db/exec'), { sql, ...(params !== undefined ? { params } : {}), ...(db_path ? { db_path } : {}), auto_wake }, { signal }),

  // Keychain (Admin-only, strips leading slashes to prevent double-slash URLs)
  keychainList: (id: string, db_path?: string, signal?: AbortSignal) =>
    requestJson<{ keys: KeychainMeta[] }>(sbx(id, `/keychain${qs({ db_path })}`), { signal }),
  keychainGet: (id: string, key: string, db_path?: string, raw_ref?: boolean, signal?: AbortSignal) =>
    requestJson<KeychainEntry>(keychainPath(id, key, db_path, raw_ref), { signal }),
  keychainSet: (id: string, key: string, valueOrPayload: KeychainSetPayload, db_path?: string) => {
    const body = typeof valueOrPayload === 'string'
      ? { value: valueOrPayload, ...(db_path ? { db_path } : {}), auto_wake: true }
      : {
          ...(valueOrPayload.value !== undefined ? { value: valueOrPayload.value } : {}),
          ...(valueOrPayload.vault_ref !== undefined ? { vault_ref: valueOrPayload.vault_ref } : {}),
          ...(db_path ? { db_path } : {}),
          auto_wake: true,
        };
    return requestJson<KeychainMeta>(keychainPath(id, key), { method: 'PUT', body });
  },
  keychainDelete: (id: string, key: string, db_path?: string) =>
    del<{ key: string; deleted: boolean }>(keychainPath(id, key, db_path)),
};
