import type { AuditEventView, SandboxProfile, SandboxToolSpec, SandboxType } from '../api/types.ts';
import { isPlainObject } from './fileOps.ts';

export interface PtyWsUrlOptions {
  cols: number;
  rows: number;
  shell: string;
  workdir: string;
}

/** Builds the PTY WebSocket URL without ever embedding the auth ticket in query params. */
export function buildPtyWsUrl(baseWs: string, opts: PtyWsUrlOptions): string {
  const sp = new URLSearchParams({
    cols: String(opts.cols),
    rows: String(opts.rows),
    shell: opts.shell.trim() || '/bin/sh',
    workdir: opts.workdir.trim() || '/workspace',
  });
  return `${baseWs}?${sp.toString()}`;
}

/** Serializes the initial PTY WebSocket auth frame sent immediately on `ws.onopen`. */
export function buildPtyAuthFrame(ticket: string): string {
  return JSON.stringify({ type: 'auth', ticket });
}

export function pullHint(code: string, message: string, status?: number): string | undefined {
  const normCode = (code ?? '').trim().toUpperCase();
  const msgLower = (message ?? '').toLowerCase();
  if (status === 409 || normCode === 'CONFLICT' || normCode.includes('CONFLICT') || msgLower.includes('already exists')) {
    return 'An image with this alias already exists. Enable "Overwrite existing (--force)" to replace it.';
  }
  if (
    status === 502 || status === 504
    || normCode === 'UPSTREAM_ERROR' || normCode === 'TIMEOUT'
    || normCode.includes('BAD_GATEWAY') || normCode.includes('REGISTRY')
  ) {
    return 'Upstream registry rejected or timed out. Verify image reference, network egress, or private registry credentials.';
  }
  return undefined;
}

export function parseProfileJson(rawJson: string, fallback: SandboxProfile): SandboxProfile {
  const parsed: unknown = JSON.parse(rawJson);
  if (!isPlainObject(parsed)) {
    throw new Error('Profile JSON must be an object');
  }
  const rawLimits = parsed.limits;
  if (rawLimits !== undefined && !isPlainObject(rawLimits)) {
    throw new Error("Profile 'limits' must be an object");
  }
  return {
    ...fallback,
    ...(parsed as Partial<SandboxProfile>),
    name: typeof parsed.name === 'string' ? parsed.name : fallback.name,
    image: typeof parsed.image === 'string' ? parsed.image : fallback.image,
    bind_cli_net: Array.isArray(parsed.bind_cli_net) ? parsed.bind_cli_net.map(String) : fallback.bind_cli_net,
    allow_cmds: Array.isArray(parsed.allow_cmds) ? parsed.allow_cmds.map(String) : parsed.allow_cmds === null ? null : fallback.allow_cmds,
    env: isPlainObject(parsed.env) ? Object.fromEntries(Object.entries(parsed.env).map(([k, v]) => [k, String(v)])) : fallback.env,
    node_selector: isPlainObject(parsed.node_selector) ? Object.fromEntries(Object.entries(parsed.node_selector).map(([k, v]) => [k, String(v)])) : fallback.node_selector,
    default_mounts: Array.isArray(parsed.default_mounts) ? (parsed.default_mounts as SandboxProfile['default_mounts']) : fallback.default_mounts,
    limits: {
      ...fallback.limits,
      ...(isPlainObject(rawLimits) ? (rawLimits as Partial<SandboxProfile['limits']>) : {}),
    },
  };
}

export function parseSandboxTypeJson(rawJson: string, fallbackProfile = 'default'): SandboxType {
  const parsed: unknown = JSON.parse(rawJson);
  if (!isPlainObject(parsed)) {
    throw new Error('SandboxType JSON must be an object');
  }
  if (parsed.tools !== undefined && !Array.isArray(parsed.tools)) {
    throw new Error("SandboxType 'tools' must be an array");
  }
  const rawTools = Array.isArray(parsed.tools) ? parsed.tools : [];
  const tools: SandboxToolSpec[] = rawTools.map((item, idx) => {
    if (!isPlainObject(item)) {
      throw new Error(`tools[${idx}] must be an object`);
    }
    return {
      name: typeof item.name === 'string' ? item.name : '',
      description: typeof item.description === 'string' ? item.description : '',
      input_schema: isPlainObject(item.input_schema) ? item.input_schema : { type: 'object', properties: {} },
      binding: isPlainObject(item.binding) ? item.binding : { kind: 'exec_argv' },
    };
  });
  return {
    name: typeof parsed.name === 'string' ? parsed.name : '',
    description: typeof parsed.description === 'string' ? parsed.description : '',
    profile: typeof parsed.profile === 'string' ? parsed.profile : fallbackProfile,
    session_mode: parsed.session_mode === 'ephemeral' ? 'ephemeral' : 'stateful',
    default_mounts: Array.isArray(parsed.default_mounts) ? (parsed.default_mounts as SandboxType['default_mounts']) : [],
    tools,
    ...(typeof parsed.updated_at === 'string' ? { updated_at: parsed.updated_at } : {}),
  };
}

export function auditEventKey(ev: AuditEventView): string {
  if (ev.id !== undefined && ev.id !== null) return `id:${ev.id}`;
  return `${ev.timestamp}|${ev.kind}|${ev.actor ?? ''}|${ev.sandbox_id ?? ''}|${ev.node_id ?? ''}|${ev.detail}`;
}

export function mergeAuditPages(latest: AuditEventView[], older: AuditEventView[]): AuditEventView[] {
  if (older.length === 0) return latest;
  const seen = new Set<string>(latest.map(auditEventKey));
  const merged = [...latest];
  for (const ev of older) {
    const key = auditEventKey(ev);
    if (!seen.has(key)) {
      seen.add(key);
      merged.push(ev);
    }
  }
  return merged;
}
