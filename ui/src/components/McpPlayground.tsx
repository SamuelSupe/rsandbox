import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Code2,
  ExternalLink,
  KeyRound,
  Play,
  RefreshCw,
  SlidersHorizontal,
  Sparkles,
} from 'lucide-react';
import { api } from '../api/client';
import type { McpRpcOutcome, McpToolDef } from '../api/types';
import { useI18n } from '../state/i18n';
import { useObservability } from '../state/observability';
import { useToast } from '../state/toast';

interface McpPlaygroundProps {
  endpoint: string;
  initialToolName?: string;
  compact?: boolean;
}

interface JsonSchemaProp {
  type?: string | string[];
  description?: string;
  enum?: unknown[];
  default?: unknown;
}

function buildDefaultsFromSchema(schema?: Record<string, unknown>): Record<string, unknown> {
  const props = (schema?.properties ?? {}) as Record<string, JsonSchemaProp>;
  const out: Record<string, unknown> = {};
  for (const [key, prop] of Object.entries(props)) {
    if (prop.default !== undefined) {
      out[key] = prop.default;
    } else if (Array.isArray(prop.enum) && prop.enum.length > 0) {
      out[key] = prop.enum[0];
    } else if (prop.type === 'boolean') {
      out[key] = false;
    }
  }
  return out;
}

export function McpPlayground({
  endpoint,
  initialToolName,
  compact = false,
}: McpPlaygroundProps) {
  const { t } = useI18n();
  const { buildTraceUrl } = useObservability();
  const toast = useToast();

  const [mcpToken, setMcpToken] = useState('');
  const [tools, setTools] = useState<McpToolDef[]>([]);
  const [loadingTools, setLoadingTools] = useState(false);
  const [toolsError, setToolsError] = useState<string | null>(null);
  const [selectedName, setSelectedName] = useState<string>(initialToolName ?? '');

  const [mode, setMode] = useState<'form' | 'json'>('form');
  const [formValues, setFormValues] = useState<Record<string, unknown>>({});
  const [rawJson, setRawJson] = useState('{\n  \n}');
  const [jsonErr, setJsonErr] = useState<string | null>(null);

  const [calling, setCalling] = useState(false);
  const [outcome, setOutcome] = useState<McpRpcOutcome | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  const loadTools = useCallback(async () => {
    setLoadingTools(true);
    setToolsError(null);
    try {
      const res = await api.mcpRpc(endpoint, 'tools/list', {}, mcpToken);
      if (res.rpcError) {
        setToolsError(`${res.rpcError.message} (code ${res.rpcError.code})`);
        setTools([]);
        return;
      }
      const list = ((res.result?.tools as McpToolDef[] | undefined) ?? []).filter(
        (item) => typeof item?.name === 'string',
      );
      setTools(list);
      setSelectedName((prev) => {
        if (initialToolName && list.some((x) => x.name === initialToolName)) {
          return initialToolName;
        }
        if (prev && list.some((x) => x.name === prev)) return prev;
        return list[0]?.name ?? '';
      });
    } catch (err) {
      setToolsError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingTools(false);
    }
  }, [endpoint, initialToolName, mcpToken]);

  useEffect(() => {
    void loadTools();
  }, [loadTools]);

  const selectedTool = useMemo(
    () => tools.find((item) => item.name === selectedName) ?? null,
    [tools, selectedName],
  );

  // Reset argument editor when switching tool
  useEffect(() => {
    if (!selectedTool) return;
    const defaults = buildDefaultsFromSchema(selectedTool.inputSchema);
    setFormValues(defaults);
    setRawJson(JSON.stringify(defaults, null, 2));
    setJsonErr(null);
  }, [selectedTool]);

  const schemaProps = useMemo(() => {
    const schema = selectedTool?.inputSchema;
    const props = (schema?.properties ?? {}) as Record<string, JsonSchemaProp>;
    const required = new Set(
      Array.isArray(schema?.required) ? (schema.required as string[]) : [],
    );
    return Object.entries(props).map(([name, prop]) => ({
      name,
      prop,
      required: required.has(name),
    }));
  }, [selectedTool]);

  const updateFormField = (key: string, val: unknown) => {
    setFormValues((prev) => {
      const next = { ...prev };
      if (val === undefined || val === '') {
        delete next[key];
      } else {
        next[key] = val;
      }
      setRawJson(JSON.stringify(next, null, 2));
      return next;
    });
  };

  const switchMode = (nextMode: 'form' | 'json') => {
    if (nextMode === 'form' && mode === 'json') {
      try {
        const parsed = JSON.parse(rawJson || '{}') as Record<string, unknown>;
        setFormValues(parsed);
        setJsonErr(null);
      } catch (err) {
        setJsonErr(err instanceof Error ? err.message : 'Invalid JSON');
        return;
      }
    } else if (nextMode === 'json') {
      setRawJson(JSON.stringify(formValues, null, 2));
      setJsonErr(null);
    }
    setMode(nextMode);
  };

  const executeTool = async () => {
    if (!selectedTool) return;
    let args: Record<string, unknown>;
    if (mode === 'json') {
      try {
        args = JSON.parse(rawJson || '{}') as Record<string, unknown>;
        setJsonErr(null);
      } catch (err) {
        setJsonErr(err instanceof Error ? err.message : 'Invalid JSON');
        return;
      }
    } else {
      args = { ...formValues };
    }

    setCalling(true);
    try {
      const res = await api.mcpRpc(
        endpoint,
        'tools/call',
        { name: selectedTool.name, arguments: args },
        mcpToken,
      );
      setOutcome(res);
      if (res.rpcError) {
        toast.pushError(`MCP error on ${selectedTool.name}`, res.rpcError.message);
      }
    } catch (err) {
      toast.pushError(`MCP call failed (${selectedTool.name})`, err);
    } finally {
      setCalling(false);
    }
  };

  const resultContent = Array.isArray(outcome?.result?.content)
    ? (outcome.result.content as Array<{ type?: string; text?: string }>)
    : [];
  const structuredContent = outcome?.result?.structuredContent;
  const isToolError = Boolean(outcome?.result?.isError || outcome?.rpcError);
  const traceUrl = buildTraceUrl(outcome?.requestId);

  return (
    <div className="space-y-3">
      {/* Header bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <Sparkles className="h-4 w-4 text-emerald-500 shrink-0" />
          <span className="text-sm font-semibold">{t('mcp.playground')}</span>
          <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300 truncate">
            POST {endpoint}
          </code>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2 py-1">
            <KeyRound className="h-3 w-3 text-slate-400" />
            <input
              type="password"
              value={mcpToken}
              onChange={(e) => setMcpToken(e.target.value)}
              placeholder="Optional MCP token override"
              aria-label="Optional MCP Bearer token override"
              className="w-40 bg-transparent text-[11px] font-mono focus:outline-none"
            />
          </div>
          <button
            type="button"
            onClick={() => void loadTools()}
            disabled={loadingTools}
            className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2.5 py-1 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingTools ? 'animate-spin' : ''}`} />
            {t('mcp.listTools')}
          </button>
        </div>
      </div>

      {toolsError && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span className="break-words">{toolsError}</span>
        </div>
      )}

      <div className={`grid gap-3 ${compact ? 'grid-cols-1' : 'grid-cols-1 lg:grid-cols-12'}`}>
        {/* Tool selector + input form */}
        <div className={`${compact ? '' : 'lg:col-span-6'} space-y-3 rounded-xl border border-hairline bg-white dark:bg-[#12161f] p-3.5`}>
          <div>
            <label className="block text-[11px] uppercase tracking-wider text-slate-500 mb-1">
              Registered MCP Tool ({tools.length})
            </label>
            <select
              value={selectedName}
              onChange={(e) => setSelectedName(e.target.value)}
              disabled={tools.length === 0}
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2.5 py-1.5 text-xs font-mono"
            >
              {tools.length === 0 ? (
                <option value="">No MCP tools advertised on {endpoint}</option>
              ) : (
                tools.map((tool) => (
                  <option key={tool.name} value={tool.name}>
                    {tool.name}
                  </option>
                ))
              )}
            </select>
            {selectedTool?.description && (
              <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
                {selectedTool.description}
              </p>
            )}
          </div>

          {selectedTool && (
            <>
              <div className="flex items-center justify-between border-t border-hairline pt-2.5">
                <div className="inline-flex rounded-lg border border-hairline p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => switchMode('form')}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-1 cursor-pointer ${
                      mode === 'form'
                        ? 'bg-emerald-600 text-white'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    <SlidersHorizontal className="h-3 w-3" /> {t('mcp.formMode')}
                  </button>
                  <button
                    type="button"
                    onClick={() => switchMode('json')}
                    className={`inline-flex items-center gap-1 rounded-md px-2 py-1 cursor-pointer ${
                      mode === 'json'
                        ? 'bg-emerald-600 text-white'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    <Code2 className="h-3 w-3" /> {t('mcp.jsonMode')}
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => void executeTool()}
                  disabled={calling}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" />
                  {calling ? 'Running…' : t('mcp.callTool')}
                </button>
              </div>

              {mode === 'form' ? (
                schemaProps.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-hairline p-3 text-xs text-slate-500">
                    This tool takes no schema arguments (empty object <code className="font-mono">{'{}'}</code>).
                  </div>
                ) : (
                  <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
                    {schemaProps.map(({ name, prop, required }) => {
                      const val = formValues[name];
                      const primaryType = Array.isArray(prop.type)
                        ? prop.type.find((x) => x !== 'null') ?? 'string'
                        : prop.type ?? 'string';
                      return (
                        <div key={name}>
                          <label className="flex items-center justify-between text-xs mb-1">
                            <span className="font-mono font-medium">
                              {name}
                              {required && <span className="text-rose-500 ml-0.5">*</span>}
                            </span>
                            <span className="text-[10px] font-mono text-slate-400">
                              {primaryType}
                            </span>
                          </label>
                          {Array.isArray(prop.enum) && prop.enum.length > 0 ? (
                            <select
                              value={val === undefined ? '' : String(val)}
                              onChange={(e) => updateFormField(name, e.target.value)}
                              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2.5 py-1.5 text-xs font-mono"
                            >
                              {!required && <option value="">(unset)</option>}
                              {prop.enum.map((opt) => (
                                <option key={String(opt)} value={String(opt)}>
                                  {String(opt)}
                                </option>
                              ))}
                            </select>
                          ) : primaryType === 'boolean' ? (
                            <label className="inline-flex items-center gap-2 text-xs cursor-pointer">
                              <input
                                type="checkbox"
                                checked={Boolean(val)}
                                onChange={(e) => updateFormField(name, e.target.checked)}
                              />
                              <span>{prop.description ?? name}</span>
                            </label>
                          ) : primaryType === 'number' || primaryType === 'integer' ? (
                            <input
                              type="number"
                              value={val === undefined ? '' : String(val)}
                              onChange={(e) => {
                                const raw = e.target.value;
                                updateFormField(
                                  name,
                                  raw === '' ? undefined : Number(raw),
                                );
                              }}
                              placeholder={prop.description ?? `Enter ${primaryType}`}
                              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2.5 py-1.5 text-xs font-mono"
                            />
                          ) : primaryType === 'object' || primaryType === 'array' ? (
                            <textarea
                              rows={3}
                              value={
                                typeof val === 'string'
                                  ? val
                                  : val !== undefined
                                    ? JSON.stringify(val, null, 2)
                                    : ''
                              }
                              onChange={(e) => {
                                const text = e.target.value;
                                try {
                                  updateFormField(name, text ? JSON.parse(text) : undefined);
                                } catch {
                                  // keep raw while typing
                                  setFormValues((prev) => ({ ...prev, [name]: text }));
                                }
                              }}
                              placeholder={primaryType === 'array' ? '["item"]' : '{"key":"val"}'}
                              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2.5 py-1.5 text-xs font-mono"
                            />
                          ) : (
                            <input
                              type="text"
                              value={val === undefined ? '' : String(val)}
                              onChange={(e) => updateFormField(name, e.target.value)}
                              placeholder={prop.description ?? `Enter ${name}`}
                              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2.5 py-1.5 text-xs font-mono"
                            />
                          )}
                          {prop.description && primaryType !== 'boolean' && (
                            <p className="mt-0.5 text-[11px] text-slate-500">{prop.description}</p>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )
              ) : (
                <div>
                  <textarea
                    rows={8}
                    value={rawJson}
                    onChange={(e) => {
                      setRawJson(e.target.value);
                      setJsonErr(null);
                    }}
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] p-2.5 text-xs font-mono"
                    spellCheck={false}
                  />
                  {jsonErr && (
                    <div className="mt-1 text-[11px] text-rose-500 font-mono">{jsonErr}</div>
                  )}
                </div>
              )}
            </>
          )}
        </div>

        {/* Result viewer */}
        <div className={`${compact ? '' : 'lg:col-span-6'} rounded-xl border border-hairline bg-white dark:bg-[#12161f] p-3.5 flex flex-col min-h-[220px]`}>
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-hairline">
            <div className="flex items-center gap-2 text-xs font-medium">
              {outcome ? (
                isToolError ? (
                  <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400">
                    <AlertTriangle className="h-3.5 w-3.5" /> Error
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" /> OK
                  </span>
                )
              ) : (
                <span className="text-slate-500">Response</span>
              )}
              {outcome && (
                <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[11px] font-mono text-slate-600 dark:text-slate-300">
                  {outcome.latencyMs} ms
                </span>
              )}
              {outcome?.requestId && (
                <span className="text-[10px] font-mono text-slate-500">
                  req:{outcome.requestId.slice(0, 10)}
                </span>
              )}
              {traceUrl && (
                <a
                  href={traceUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-0.5 text-[11px] text-sky-600 dark:text-sky-400 hover:underline"
                >
                  {t('obs.openTrace')} <ExternalLink className="h-3 w-3" />
                </a>
              )}
            </div>
            {outcome && (
              <button
                type="button"
                onClick={() => setShowRaw((v) => !v)}
                className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer"
              >
                {showRaw ? 'Formatted View' : 'Raw JSON-RPC'}
              </button>
            )}
          </div>

          {!outcome ? (
            <div className="flex-1 flex items-center justify-center text-xs text-slate-500 p-6 text-center">
              Select a tool, fill its schema arguments, and click{' '}
              <strong className="mx-1 font-medium text-slate-700 dark:text-slate-300">
                {t('mcp.callTool')}
              </strong>{' '}
              to test JSON-RPC execution live.
            </div>
          ) : showRaw ? (
            <pre className="mt-2 flex-1 overflow-auto rounded-lg bg-[#0d1117] p-3 text-[11px] font-mono text-slate-200">
              {JSON.stringify(outcome.raw, null, 2)}
            </pre>
          ) : (
            <div className="mt-2 flex-1 space-y-2.5 overflow-auto">
              {outcome.rpcError && (
                <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs font-mono text-rose-700 dark:text-rose-300">
                  [{outcome.rpcError.code}] {outcome.rpcError.message}
                </div>
              )}
              {resultContent.map((part, idx) => (
                <div key={idx}>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                    content[{idx}] ({part.type ?? 'text'})
                  </div>
                  <pre className="overflow-auto rounded-lg bg-[#0d1117] p-3 text-xs font-mono text-emerald-200 whitespace-pre-wrap break-words max-h-60">
                    {part.text ?? JSON.stringify(part, null, 2)}
                  </pre>
                </div>
              ))}
              {structuredContent !== undefined && (
                <div>
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-1">
                    structuredContent
                  </div>
                  <pre className="overflow-auto rounded-lg bg-[#0d1117] p-3 text-[11px] font-mono text-sky-200 max-h-60">
                    {JSON.stringify(structuredContent, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
