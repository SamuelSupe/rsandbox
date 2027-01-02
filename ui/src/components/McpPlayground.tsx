import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle, CheckCircle2, Code2, ExternalLink, FileCode, FolderOpen, KeyRound,
  Play, RefreshCw, SlidersHorizontal, Sparkles, Square, Wrench,
} from 'lucide-react';
import { ApiError, api, describeError, getApiToken, isAbortError } from '../api/client';
import { readLineStream } from '../api/stream';
import type { McpResourceItem, McpResourceTemplate, McpRpcOutcome, McpToolDef } from '../api/types';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { useObservability } from '../state/observability';
import { useToast } from '../state/toast';
import { buildSafeImageDataUrl, isPlainObject } from '../utils/fileOps';
import { Btn, CheckBox, ErrorBanner, Input, ModeToggle, Select, Textarea } from './ui';

interface JsonSchemaProp { type?: string | string[]; description?: string; enum?: unknown[]; default?: unknown; }

function buildDefaults(schema?: Record<string, unknown>): Record<string, unknown> {
  const props = (schema?.properties ?? {}) as Record<string, JsonSchemaProp>;
  const req = new Set(Array.isArray(schema?.required) ? (schema.required as string[]) : []);
  const out: Record<string, unknown> = {};
  for (const [k, p] of Object.entries(props)) {
    if (p.default !== undefined) out[k] = p.default;
    else if (req.has(k) && Array.isArray(p.enum) && p.enum.length > 0) out[k] = p.enum[0];
  }
  return out;
}

export function McpPlayground({ endpoint, initialToolName, compact = false }: { endpoint: string; initialToolName?: string; compact?: boolean }) {
  const { isAdmin } = useAuth();
  const { t } = useI18n();
  const { buildTraceUrl } = useObservability();
  const { pushError, pushSuccess } = useToast();

  const [activeView, setActiveView] = useState<'tools' | 'resources'>('tools');
  const [mcpToken, setMcpToken] = useState('');
  const [debouncedToken, setDebouncedToken] = useState('');
  const [mcpAuthRequired, setMcpAuthRequired] = useState(false);
  const [tools, setTools] = useState<McpToolDef[]>([]);
  const [loadingTools, setLoadingTools] = useState(false);
  const [toolsError, setToolsError] = useState<string | null>(null);
  const [selectedName, setSelectedName] = useState(initialToolName ?? '');

  const [resources, setResources] = useState<McpResourceItem[]>([]);
  const [templates, setTemplates] = useState<McpResourceTemplate[]>([]);
  const [loadingRes, setLoadingRes] = useState(false);
  const [resError, setResError] = useState<string | null>(null);
  const [resourceUri, setResourceUri] = useState('');
  const [readingRes, setReadingRes] = useState(false);
  const [resOutcome, setResOutcome] = useState<McpRpcOutcome | null>(null);

  const [mode, setMode] = useState<'form' | 'json'>('form');
  const [formValues, setFormValues] = useState<Record<string, unknown>>({});
  const [rawJson, setRawJson] = useState('{\n  \n}');
  const [jsonErr, setJsonErr] = useState<string | null>(null);
  const [calling, setCalling] = useState(false);
  const [progressInfo, setProgressInfo] = useState<{ progress: number; message?: string } | null>(null);
  const [outcome, setOutcome] = useState<McpRpcOutcome | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  const activeRpcIdRef = useRef<string | null>(null);
  const aborts = useRef<{ sse?: AbortController; call?: AbortController; tools?: AbortController; res?: AbortController }>({});

  useEffect(() => {
    const id = window.setTimeout(() => setDebouncedToken(mcpToken), 300);
    return () => window.clearTimeout(id);
  }, [mcpToken]);

  useEffect(() => {
    setOutcome(null); setResOutcome(null); setResourceUri(''); setToolsError(null); setResError(null); setMcpAuthRequired(false);
    return () => { Object.values(aborts.current).forEach((c) => c?.abort()); };
  }, [endpoint]);

  const effectiveDebouncedToken = debouncedToken.trim() ? debouncedToken.trim() : undefined;
  const effectiveLiveToken = mcpToken.trim() ? mcpToken.trim() : undefined;

  const loadTools = useCallback(async () => {
    aborts.current.tools?.abort();
    const ac = (aborts.current.tools = new AbortController());
    setLoadingTools(true); setToolsError(null);
    try {
      const res = await api.mcpRpc(endpoint, 'tools/list', {}, effectiveDebouncedToken, undefined, ac.signal);
      if (ac.signal.aborted) return;
      setMcpAuthRequired(false);
      if (res.rpcError) { setToolsError(`${res.rpcError.message} (code ${res.rpcError.code})`); setTools([]); return; }
      const list = ((res.result?.tools as McpToolDef[] | undefined) ?? []).filter((x) => typeof x?.name === 'string');
      setTools(list);
      setSelectedName((prev) =>
        (initialToolName && list.some((x) => x.name === initialToolName) ? initialToolName : prev && list.some((x) => x.name === prev) ? prev : list[0]?.name ?? ''),
      );
    } catch (err) {
      if (!ac.signal.aborted && !isAbortError(err)) {
        if (err instanceof ApiError && err.status === 401) {
          setMcpAuthRequired(true);
          setTools([]);
          setToolsError(null);
        } else {
          setToolsError(describeError(err));
        }
      }
    } finally {
      if (!ac.signal.aborted) setLoadingTools(false);
    }
  }, [endpoint, initialToolName, effectiveDebouncedToken]);

  const loadResources = useCallback(async () => {
    aborts.current.res?.abort();
    const ac = (aborts.current.res = new AbortController());
    setLoadingRes(true); setResError(null);
    try {
      const [listRes, tplRes] = await Promise.all([
        api.mcpRpc(endpoint, 'resources/list', {}, effectiveDebouncedToken, undefined, ac.signal),
        api.mcpRpc(endpoint, 'resources/templates/list', {}, effectiveDebouncedToken, undefined, ac.signal),
      ]);
      if (ac.signal.aborted) return;
      setMcpAuthRequired(false);
      const rpcErr = listRes.rpcError ?? tplRes.rpcError;
      if (rpcErr) setResError(`${rpcErr.message} (code ${rpcErr.code})`);
      const items = (listRes.result?.resources as McpResourceItem[] | undefined) ?? [];
      setResources(items);
      setTemplates((tplRes.result?.resourceTemplates as McpResourceTemplate[] | undefined) ?? []);
      setResourceUri((prev) => prev || items[0]?.uri || '');
    } catch (err) {
      if (!ac.signal.aborted && !isAbortError(err)) {
        if (err instanceof ApiError && err.status === 401) {
          setMcpAuthRequired(true);
          setResources([]);
          setTemplates([]);
          setResError(null);
        } else {
          setResError(describeError(err));
          pushError('Failed to list MCP resources', err);
        }
      }
    } finally {
      if (!ac.signal.aborted) setLoadingRes(false);
    }
  }, [endpoint, effectiveDebouncedToken, pushError]);

  const canCallMcp = isAdmin || Boolean(debouncedToken.trim());

  const readResource = async (uriToRead: string) => {
    const uri = uriToRead.trim();
    if (!uri || !canCallMcp) return;
    setResourceUri(uri); setReadingRes(true);
    try {
      const res = await api.mcpRpc(endpoint, 'resources/read', { uri }, effectiveLiveToken);
      setMcpAuthRequired(false);
      setResOutcome(res);
      if (res.rpcError) pushError('MCP resources/read error', res.rpcError.message);
    } catch (err) {
      if (!isAbortError(err)) {
        if (err instanceof ApiError && err.status === 401) setMcpAuthRequired(true);
        else pushError('MCP resources/read failed', err);
      }
    }
    finally { setReadingRes(false); }
  };

  useEffect(() => { if (canCallMcp) void loadTools(); else { setTools([]); setToolsError(null); } }, [loadTools, canCallMcp]);
  useEffect(() => { if (activeView === 'resources' && canCallMcp) void loadResources(); }, [activeView, loadResources, canCallMcp]);

  const selectedTool = useMemo(() => tools.find((x) => x.name === selectedName) ?? null, [tools, selectedName]);
  useEffect(() => {
    if (!selectedTool) return;
    const defaults = buildDefaults(selectedTool.inputSchema);
    setFormValues(defaults); setRawJson(JSON.stringify(defaults, null, 2)); setJsonErr(null);
  }, [selectedTool]);

  const schemaProps = useMemo(() => {
    const s = selectedTool?.inputSchema;
    const req = new Set(Array.isArray(s?.required) ? (s.required as string[]) : []);
    return Object.entries((s?.properties ?? {}) as Record<string, JsonSchemaProp>).map(([name, prop]) => ({ name, prop, required: req.has(name) }));
  }, [selectedTool]);

  const updateField = (key: string, val: unknown, allowEmpty = false) => {
    const next = { ...formValues };
    if (val === undefined || (!allowEmpty && val === '')) delete next[key];
    else next[key] = val;
    setFormValues(next); setRawJson(JSON.stringify(next, null, 2));
  };

  const switchMode = (nextMode: 'form' | 'json') => {
    if (nextMode === 'form' && mode === 'json') {
      try {
        const parsed: unknown = JSON.parse(rawJson || '{}');
        if (!isPlainObject(parsed)) {
          setJsonErr('Tool arguments must be a JSON object');
          return;
        }
        setFormValues(parsed); setJsonErr(null);
      } catch (err) { setJsonErr(err instanceof Error ? err.message : 'Invalid JSON'); return; }
    } else if (nextMode === 'json') {
      setRawJson(JSON.stringify(formValues, null, 2)); setJsonErr(null);
    }
    setMode(nextMode);
  };

  const cancelCall = async () => {
    const reqId = activeRpcIdRef.current;
    if (!reqId) return;
    try {
      await api.mcpNotify(endpoint, 'notifications/cancelled', { requestId: reqId, reason: 'Cancelled from Web UI' }, effectiveLiveToken);
      pushSuccess('Cancellation sent', `notifications/cancelled (id=${reqId})`);
    } catch (err) { pushError('Failed to send cancellation', err); }
  };

  const executeTool = async () => {
    if (!selectedTool || !canCallMcp || calling) return;
    let args: Record<string, unknown>;
    if (mode === 'json') {
      try {
        const parsed: unknown = JSON.parse(rawJson || '{}');
        if (!isPlainObject(parsed)) {
          setJsonErr('Tool arguments must be a JSON object');
          return;
        }
        args = parsed; setJsonErr(null);
      } catch (err) { setJsonErr(err instanceof Error ? err.message : 'Invalid JSON'); return; }
    } else args = { ...formValues };

    const rpcId = `ui_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const progressToken = `pt_${rpcId}`;
    activeRpcIdRef.current = rpcId;
    setCalling(true); setProgressInfo({ progress: 0, message: 'Dispatching…' });
    aborts.current.call?.abort();
    aborts.current.sse?.abort();
    const callAc = (aborts.current.call = new AbortController());
    const sseAc = (aborts.current.sse = new AbortController());
    const tok = mcpToken.trim() || getApiToken();

    void (async () => {
      try {
        const resp = await fetch(endpoint, { method: 'GET', credentials: 'same-origin', headers: { Accept: 'text/event-stream', ...(tok ? { Authorization: `Bearer ${tok}` } : {}) }, signal: sseAc.signal });
        if (!resp.ok || !resp.body) return;
        await readLineStream(resp.body, (line) => {
          if (!line.startsWith('data:')) return;
          try {
            const msg = JSON.parse(line.slice(5).trim()) as { method?: string; params?: { progressToken?: string; progress?: number; message?: string } };
            if (msg.method === 'notifications/progress' && msg.params?.progressToken === progressToken) {
              setProgressInfo({ progress: Number(msg.params.progress ?? 0), message: msg.params.message });
            }
          } catch { /* ignore */ }
        }, sseAc.signal);
      } catch { /* ignore */ }
    })();

    try {
      const res = await api.mcpRpc(endpoint, 'tools/call', { name: selectedTool.name, arguments: args, _meta: { progressToken } }, effectiveLiveToken, rpcId, callAc.signal);
      if (callAc.signal.aborted) return;
      setMcpAuthRequired(false);
      setOutcome(res);
      if (res.rpcError) pushError(`MCP error on ${selectedTool.name}`, res.rpcError.message);
    } catch (err) {
      if (!callAc.signal.aborted && !isAbortError(err)) {
        if (err instanceof ApiError && err.status === 401) setMcpAuthRequired(true);
        else pushError(`MCP call failed (${selectedTool.name})`, err);
      }
    } finally {
      sseAc.abort();
      if (aborts.current.sse === sseAc) aborts.current.sse = undefined;
      if (aborts.current.call === callAc) aborts.current.call = undefined;
      activeRpcIdRef.current = null; setCalling(false); setProgressInfo(null);
    }
  };

  type ContentPart = { type?: string; text?: string; data?: string; mimeType?: string; resource?: { uri?: string; mimeType?: string; text?: string; blob?: string } };
  type ResPart = { uri?: string; mimeType?: string; text?: string; blob?: string };
  const resultContent = Array.isArray(outcome?.result?.content) ? (outcome.result.content as ContentPart[]) : [];
  const resContents = Array.isArray(resOutcome?.result?.contents) ? (resOutcome.result.contents as ResPart[]) : [];
  const structured = outcome?.result?.structuredContent;
  const isToolErr = Boolean(outcome?.result?.isError || outcome?.rpcError);
  const traceUrl = buildTraceUrl(outcome?.requestId);
  const gridCls = `grid gap-3 ${compact ? 'grid-cols-1' : 'grid-cols-1 lg:grid-cols-12'}`;
  const panelCls = 'rounded-xl border border-hairline bg-white dark:bg-[#12161f] p-3.5';

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <Sparkles className="h-4 w-4 text-emerald-500 shrink-0" />
          <span className="text-sm font-semibold">{t('mcp.playground')}</span>
          <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300 truncate">POST {endpoint}</code>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ModeToggle solid value={activeView} onChange={setActiveView} options={[
            { value: 'tools', label: t('mcp.toolsTab'), icon: <Wrench className="h-3 w-3" /> },
            { value: 'resources', label: t('mcp.resourcesTab'), icon: <FolderOpen className="h-3 w-3" /> },
          ]} />
          <div className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2 py-1">
            <KeyRound className="h-3 w-3 text-slate-400" />
            <input type="password" value={mcpToken} onChange={(e) => setMcpToken(e.target.value)} placeholder="Optional MCP token override" aria-label="Optional MCP Bearer token override" className="w-36 bg-transparent text-[11px] font-mono focus:outline-none" />
          </div>
          <Btn onClick={() => void (activeView === 'tools' ? loadTools() : loadResources())} disabled={!canCallMcp || (activeView === 'tools' ? loadingTools : loadingRes)}>
            <RefreshCw className={`h-3.5 w-3.5 ${(activeView === 'tools' ? loadingTools : loadingRes) ? 'animate-spin' : ''}`} />
            {activeView === 'tools' ? t('mcp.listTools') : 'resources/list'}
          </Btn>
        </div>
      </div>

      {!canCallMcp && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
          {t('role.mcpViewerNotice')}
        </div>
      )}

      {canCallMcp && mcpAuthRequired && (
        <div role="alert" className="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300 flex items-center gap-2">
          <KeyRound className="h-3.5 w-3.5 shrink-0" />
          <span>
            MCP endpoint returned <code>401 Unauthorized</code>. This controller appears to enforce a separate <code>--mcp-token</code>; enter your MCP Bearer token in the override field above (your admin session stays signed in).
          </span>
        </div>
      )}

      {activeView === 'resources' ? (
        <div className="space-y-3">
          {resError && <ErrorBanner message={resError} />}
          <div className={gridCls}>
            <div className={`${compact ? '' : 'lg:col-span-5'} ${panelCls} space-y-3 text-xs`}>
              <div className="space-y-1.5">
                <label className="block text-[10px] uppercase text-slate-500">Read Resource URI (rsandbox://...)</label>
                <div className="flex items-center gap-1.5">
                  <Input mono value={resourceUri} onChange={(e) => setResourceUri(e.target.value)} placeholder="rsandbox://<sandbox_id>/sqlite/schema" className="flex-1 min-w-0" />
                  <Btn variant="primary" disabled={!canCallMcp || readingRes || !resourceUri.trim()} onClick={() => void readResource(resourceUri)}>{readingRes ? '…' : 'Read'}</Btn>
                </div>
              </div>
              {templates.length > 0 && (
                <div className="space-y-1 border-t border-hairline pt-2.5">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500">Resource Templates ({templates.length})</div>
                  {templates.map((tpl) => (
                    <div key={tpl.uriTemplate} className="rounded-lg border border-hairline bg-slate-50/70 dark:bg-[#0d1118] px-2.5 py-1.5">
                      <div className="font-mono text-[11px] text-emerald-700 dark:text-emerald-400 break-all">{tpl.uriTemplate}</div>
                      {tpl.description && <div className="text-[11px] text-slate-500">{tpl.description}</div>}
                    </div>
                  ))}
                </div>
              )}
              <div className="space-y-1 border-t border-hairline pt-2.5">
                <div className="text-[10px] uppercase tracking-wider text-slate-500">Discovered Resources ({resources.length})</div>
                {resources.length === 0 ? (
                  <div className="text-[11px] text-slate-500 py-2">No direct resources enumerated on this endpoint (use templates above or a pinned sandbox endpoint).</div>
                ) : (
                  <div className="max-h-60 overflow-y-auto divide-y divide-slate-200/50 dark:divide-slate-800/60">
                    {resources.map((item) => (
                      <button key={item.uri} type="button" onClick={() => void readResource(item.uri)} className="w-full text-left py-1.5 px-1.5 hover:bg-emerald-500/10 rounded flex items-center justify-between gap-2 cursor-pointer">
                        <span className="inline-flex items-center gap-1.5 min-w-0 font-mono text-[11px]">
                          <FileCode className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                          <span className="truncate">{item.name}</span>
                        </span>
                        <span className="font-mono text-[10px] text-slate-400 shrink-0">{item.mimeType ?? ''}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>

            <div className={`${compact ? '' : 'lg:col-span-7'} ${panelCls} space-y-2.5 text-xs min-h-[220px]`}>
              <div className="font-semibold text-slate-700 dark:text-slate-300 border-b border-hairline pb-2">
                Resource Preview
                {resOutcome && <span className="ml-2 font-mono text-[11px] text-slate-500">{resOutcome.latencyMs} ms</span>}
              </div>
              {!resOutcome ? (
                <div className="py-10 text-center text-slate-500">Select a resource or enter an <code className="font-mono">rsandbox://</code> URI and click Read.</div>
              ) : resOutcome.rpcError ? (
                <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 font-mono text-rose-700 dark:text-rose-300">[{resOutcome.rpcError.code}] {resOutcome.rpcError.message}</div>
              ) : resContents.map((entry, idx) => {
                const safeImg = buildSafeImageDataUrl(entry.mimeType, entry.blob);
                return (
                  <div key={idx} className="space-y-2">
                    <div className="font-mono text-[11px] text-slate-500 break-all">{entry.uri} {entry.mimeType ? `(${entry.mimeType})` : ''}</div>
                    {safeImg ? (
                      <div className="rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-3 flex justify-center">
                        <img src={safeImg} alt={entry.uri ?? 'resource image'} className="max-h-80 max-w-full rounded object-contain" />
                      </div>
                    ) : (
                      <pre className="rounded-lg bg-[#0d1117] p-3 font-mono text-[11px] text-emerald-200 overflow-auto max-h-80 whitespace-pre-wrap break-words">{entry.text ?? entry.blob ?? '(empty)'}</pre>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      ) : (
        <>
          {toolsError && <ErrorBanner message={toolsError} />}
          <div className={gridCls}>
            <div className={`${compact ? '' : 'lg:col-span-6'} ${panelCls} space-y-3`}>
              <div>
                <label className="block text-[11px] uppercase tracking-wider text-slate-500 mb-1">Registered MCP Tool ({tools.length})</label>
                <Select mono value={selectedName} onChange={(e) => setSelectedName(e.target.value)} disabled={tools.length === 0}>
                  {tools.length === 0
                    ? <option value="">No MCP tools advertised on {endpoint}</option>
                    : tools.map((tool) => <option key={tool.name} value={tool.name}>{tool.name}</option>)}
                </Select>
                {selectedTool?.description && <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">{selectedTool.description}</p>}
              </div>

              {selectedTool && (
                <>
                  <div className="flex items-center justify-between border-t border-hairline pt-2.5">
                    <ModeToggle solid value={mode} onChange={switchMode} options={[
                      { value: 'form', label: t('mcp.formMode'), icon: <SlidersHorizontal className="h-3 w-3" /> },
                      { value: 'json', label: t('mcp.jsonMode'), icon: <Code2 className="h-3 w-3" /> },
                    ]} />
                    <div className="flex items-center gap-1.5">
                      {calling && <Btn variant="dangerSoft" onClick={() => void cancelCall()}><Square className="h-3 w-3" /> {t('mcp.cancelCall')}</Btn>}
                      <Btn variant="primary" onClick={() => void executeTool()} disabled={!canCallMcp || calling}>
                        <Play className="h-3.5 w-3.5" /> {calling ? 'Running…' : t('mcp.callTool')}
                      </Btn>
                    </div>
                  </div>

                  {calling && progressInfo && (
                    <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/8 px-2.5 py-1.5 text-[11px] font-mono text-emerald-800 dark:text-emerald-300 flex items-center justify-between gap-2">
                      <span className="truncate">progress: {progressInfo.progress} B{progressInfo.message ? ` · ${progressInfo.message}` : ''}</span>
                      <span className="animate-pulse shrink-0">live SSE</span>
                    </div>
                  )}

                  {mode === 'form' ? (
                    schemaProps.length === 0 ? (
                      <div className="rounded-lg border border-dashed border-hairline p-3 text-xs text-slate-500">
                        This tool takes no schema arguments (empty object <code className="font-mono">{'{}'}</code>).
                      </div>
                    ) : (
                      <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
                        {schemaProps.map(({ name, prop, required }) => {
                          const val = formValues[name];
                          const pType = Array.isArray(prop.type) ? (prop.type.find((x) => x !== 'null') ?? 'string') : (prop.type ?? 'string');
                          return (
                            <div key={name}>
                              <label className="flex items-center justify-between text-xs mb-1">
                                <span className="font-mono font-medium">{name}{required && <span className="text-rose-500 ml-0.5">*</span>}</span>
                                <span className="text-[10px] font-mono text-slate-400">{pType}</span>
                              </label>
                              {Array.isArray(prop.enum) && prop.enum.length > 0 ? (
                                <Select mono value={val === undefined ? '' : String(val)} onChange={(e) => updateField(name, e.target.value)}>
                                  {!required && <option value="">(unset)</option>}
                                  {prop.enum.map((opt) => <option key={String(opt)} value={String(opt)}>{String(opt)}</option>)}
                                </Select>
                              ) : pType === 'boolean' ? (
                                <CheckBox checked={Boolean(val)} onChange={(v) => updateField(name, v)} label={prop.description ?? name} />
                              ) : pType === 'number' || pType === 'integer' ? (
                                <Input mono type="number" value={val === undefined ? '' : String(val)} onChange={(e) => updateField(name, e.target.value === '' ? undefined : Number(e.target.value))} placeholder={prop.description ?? `Enter ${pType}`} />
                              ) : pType === 'object' || pType === 'array' ? (
                                <Textarea
                                  mono rows={3}
                                  value={typeof val === 'string' ? val : val !== undefined ? JSON.stringify(val, null, 2) : ''}
                                  onChange={(e) => {
                                    const text = e.target.value;
                                    try { updateField(name, text ? JSON.parse(text) : undefined); }
                                    catch { setFormValues((prev) => ({ ...prev, [name]: text })); }
                                  }}
                                  placeholder={pType === 'array' ? '["item"]' : '{"key":"val"}'}
                                />
                              ) : (
                                <Input mono type="text" value={val === undefined ? '' : String(val)} onChange={(e) => updateField(name, e.target.value, required)} placeholder={prop.description ?? `Enter ${name}`} />
                              )}
                              {prop.description && pType !== 'boolean' && <p className="mt-0.5 text-[11px] text-slate-500">{prop.description}</p>}
                            </div>
                          );
                        })}
                      </div>
                    )
                  ) : (
                    <div>
                      <Textarea mono rows={8} value={rawJson} onChange={(e) => { setRawJson(e.target.value); setJsonErr(null); }} spellCheck={false} />
                      {jsonErr && <div className="mt-1 text-[11px] text-rose-500 font-mono">{jsonErr}</div>}
                    </div>
                  )}
                </>
              )}
            </div>

            <div className={`${compact ? '' : 'lg:col-span-6'} ${panelCls} flex flex-col min-h-[220px]`}>
              <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-hairline">
                <div className="flex items-center gap-2 text-xs font-medium">
                  {outcome ? (
                    isToolErr
                      ? <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400"><AlertTriangle className="h-3.5 w-3.5" /> Error</span>
                      : <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400"><CheckCircle2 className="h-3.5 w-3.5" /> OK</span>
                  ) : <span className="text-slate-500">Response</span>}
                  {outcome && <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300">{outcome.latencyMs} ms</span>}
                  {outcome?.requestId && <span className="text-[10px] font-mono text-slate-500">req:{outcome.requestId.slice(0, 10)}</span>}
                  {traceUrl && (
                    <a href={traceUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-0.5 text-[11px] text-sky-600 dark:text-sky-400 hover:underline">
                      {t('obs.openTrace')} <ExternalLink className="h-3 w-3" />
                    </a>
                  )}
                </div>
                {outcome && (
                  <button type="button" onClick={() => setShowRaw((v) => !v)} className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer">
                    {showRaw ? 'Formatted View' : 'Raw JSON-RPC'}
                  </button>
                )}
              </div>

              {!outcome ? (
                <div className="flex-1 flex items-center justify-center text-xs text-slate-500 p-6 text-center">
                  Select a tool, fill its schema arguments, and click <strong className="mx-1 font-medium text-slate-700 dark:text-slate-300">{t('mcp.callTool')}</strong> to test JSON-RPC execution live.
                </div>
              ) : showRaw ? (
                <pre className="mt-2 flex-1 overflow-auto rounded-lg bg-[#0d1117] p-3 text-[11px] font-mono text-slate-200">{JSON.stringify(outcome.raw, null, 2)}</pre>
              ) : (
                <div className="mt-2 flex-1 space-y-2.5 overflow-auto">
                  {outcome.rpcError && (
                    <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs font-mono text-rose-700 dark:text-rose-300">
                      [{outcome.rpcError.code}] {outcome.rpcError.message}
                    </div>
                  )}
                  {resultContent.map((part, idx) => {
                    const safeImg = part.type === 'image' ? buildSafeImageDataUrl(part.mimeType, part.data) : null;
                    return (
                      <div key={idx}>
                        <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">content[{idx}] ({part.type ?? 'text'}{part.mimeType ? ` · ${part.mimeType}` : ''})</div>
                        {safeImg ? (
                          <div className="rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-3 flex justify-center">
                            <img src={safeImg} alt={`MCP image output ${idx}`} className="max-h-72 max-w-full rounded object-contain" />
                          </div>
                        ) : part.type === 'image' ? (
                          <pre className="overflow-auto rounded-lg bg-[#0d1117] p-3 text-xs font-mono text-amber-300 whitespace-pre-wrap break-words max-h-60">
                            {`[inline image preview blocked for MIME type '${part.mimeType ?? 'unknown'}' (${part.data ? `${part.data.length} base64 chars` : 'empty'})]`}
                          </pre>
                        ) : part.type === 'resource' && part.resource ? (
                          <div className="rounded-lg border border-hairline bg-[#0d1117] p-3 text-xs font-mono text-sky-200 space-y-1">
                            <div className="text-[11px] text-slate-400 break-all">{part.resource.uri} {part.resource.mimeType ? `(${part.resource.mimeType})` : ''}</div>
                            <pre className="overflow-auto max-h-48 whitespace-pre-wrap break-words text-emerald-200">
                              {part.resource.text ?? (part.resource.blob ? `[base64 blob: ${part.resource.blob.length} chars]` : '(empty)')}
                            </pre>
                          </div>
                        ) : (
                          <pre className="overflow-auto rounded-lg bg-[#0d1117] p-3 text-xs font-mono text-emerald-200 whitespace-pre-wrap break-words max-h-60">
                            {part.text ?? JSON.stringify(part, null, 2)}
                          </pre>
                        )}
                      </div>
                    );
                  })}
                  {structured !== undefined && (
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">structuredContent</div>
                      <pre className="overflow-auto rounded-lg bg-[#0d1117] p-3 text-[11px] font-mono text-sky-200 max-h-60">{JSON.stringify(structured, null, 2)}</pre>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
