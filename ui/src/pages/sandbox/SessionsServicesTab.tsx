import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, Play, Plus, RefreshCw, ScrollText, Square, Terminal, Trash2, Zap } from 'lucide-react';
import { api, describeError, isAbortError } from '../../api/client';
import type { ServiceInfo, ServiceLogsResponse, SessionExecResponse, SessionInfo, SessionKind } from '../../api/types';
import { useAuth } from '../../state/auth';
import { useI18n } from '../../state/i18n';
import { useToast } from '../../state/toast';
import { Badge, Btn, Card, CheckBox, ErrorBanner, Input, Select, Textarea, type Tone } from '../../components/ui';
import { buildSafeImageDataUrl } from '../../utils/fileOps';
import { formatBytes, formatRelativeTime } from '../../utils/format';

function splitCommandArgs(input: string): string[] {
  const out: string[] = [];
  let cur = '', quote: '"' | "'" | null = null;
  for (const ch of input) {
    if (quote) { if (ch === quote) quote = null; else cur += ch; }
    else if (ch === '"' || ch === "'") quote = ch;
    else if (/\s/.test(ch)) { if (cur) { out.push(cur); cur = ''; } }
    else cur += ch;
  }
  if (cur) out.push(cur);
  return out;
}

const STATUS_TONE: Record<string, Tone> = { running: 'emerald', ready: 'emerald', busy: 'amber', starting: 'amber', exited: 'slate', failed: 'rose' };
const STARTER_SNIPPET: Record<SessionKind, string> = {
  python: 'x = 41\nprint(f"ready: {x + 1}")',
  node: 'globalThis.counter = (globalThis.counter ?? 0) + 1;\nconsole.log("counter:", globalThis.counter);',
  shell: 'pwd && ls -la /workspace',
};

export function SessionsServicesTab({ sandboxId }: { sandboxId: string }) {
  const { isAdmin } = useAuth();
  const { t } = useI18n();
  const { pushError, pushSuccess } = useToast();

  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [services, setServices] = useState<ServiceInfo[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [newKind, setNewKind] = useState<SessionKind>('shell');
  const [newWorkdir, setNewWorkdir] = useState('/workspace');
  const [creatingSession, setCreatingSession] = useState(false);

  const [selectedSid, setSelectedSid] = useState('');
  const [codeInput, setCodeInput] = useState('');
  const [autoAttachImages, setAutoAttachImages] = useState(true);
  const [runningCode, setRunningCode] = useState(false);
  const [lastExec, setLastExec] = useState<SessionExecResponse | null>(null);
  const [execErr, setExecErr] = useState<string | null>(null);

  const [svc, setSvc] = useState({ name: '', cmd: '', workdir: '/workspace', readyRegex: '', starting: false });
  const [logsTarget, setLogsTarget] = useState<string | null>(null);
  const [logsData, setLogsData] = useState<ServiceLogsResponse | null>(null);
  const [loadingLogs, setLoadingLogs] = useState(false);

  const refreshAbortRef = useRef<AbortController | null>(null);
  const logsAbortRef = useRef<AbortController | null>(null);

  const refreshAll = useCallback(async () => {
    refreshAbortRef.current?.abort();
    const ac = (refreshAbortRef.current = new AbortController());
    setLoading(true);
    try {
      const [sRes, svcRes] = await Promise.allSettled([api.listSessions(sandboxId, ac.signal), api.listServices(sandboxId, ac.signal)]);
      if (ac.signal.aborted) return;
      const errs: string[] = [];
      if (sRes.status === 'fulfilled') {
        const list = Array.isArray(sRes.value) ? sRes.value : [];
        setSessions(list);
        setSelectedSid((prev) => (prev && list.some((s) => s.session_id === prev) ? prev : list[0]?.session_id ?? ''));
      } else if (!isAbortError(sRes.reason)) errs.push(`Sessions: ${describeError(sRes.reason)}`);
      if (svcRes.status === 'fulfilled') setServices(Array.isArray(svcRes.value) ? svcRes.value : []);
      else if (!isAbortError(svcRes.reason)) errs.push(`Services: ${describeError(svcRes.reason)}`);
      setLoadError(errs.length ? errs.join(' · ') : null);
    } finally { if (!ac.signal.aborted) setLoading(false); }
  }, [sandboxId]);

  useEffect(() => {
    setSessions([]); setServices([]); setSelectedSid(''); setLastExec(null); setExecErr(null); setLoadError(null); setLogsTarget(null); setLogsData(null);
    void refreshAll();
    return () => { refreshAbortRef.current?.abort(); logsAbortRef.current?.abort(); };
  }, [sandboxId, refreshAll]);

  const handleCreateSession = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingSession(true);
    try {
      const info = await api.createSession(sandboxId, { kind: newKind, workdir: newWorkdir.trim() || '/workspace' });
      pushSuccess('Session started', `${info.kind} (${info.session_id})`);
      setSelectedSid(info.session_id);
      if (!codeInput.trim()) setCodeInput(STARTER_SNIPPET[newKind]);
      await refreshAll();
    } catch (err) { pushError('Create session failed', err); }
    finally { setCreatingSession(false); }
  };

  const handleRunSnippet = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSid || !codeInput.trim()) return;
    setRunningCode(true); setExecErr(null);
    try {
      setLastExec(await api.execSession(sandboxId, selectedSid, { code: codeInput, auto_attach_images: autoAttachImages }));
      await refreshAll();
    } catch (err) { setExecErr(describeError(err)); pushError('Session execution failed', err); }
    finally { setRunningCode(false); }
  };

  const handleInterrupt = async (sid: string) => {
    try { await api.interruptSession(sandboxId, sid); pushSuccess('Interrupt sent (SIGINT)', sid); }
    catch (err) { pushError('Interrupt failed', err); }
  };

  const handleCloseSession = async (sid: string) => {
    try {
      await api.closeSession(sandboxId, sid);
      pushSuccess('Session closed', sid);
      if (selectedSid === sid) { setSelectedSid(''); setLastExec(null); }
      await refreshAll();
    } catch (err) { pushError('Close session failed', err); }
  };

  const handleStartService = async (e: React.FormEvent) => {
    e.preventDefault();
    const name = svc.name.trim(), command = splitCommandArgs(svc.cmd.trim());
    if (!name || command.length === 0) return;
    setSvc((s) => ({ ...s, starting: true }));
    try {
      const info = await api.startService(sandboxId, {
        name, command, workdir: svc.workdir.trim() || '/workspace',
        ...(svc.readyRegex.trim() ? { ready_regex: svc.readyRegex.trim(), wait_ready_ms: 8000 } : {}),
      });
      pushSuccess('Service started', `${info.name} (${info.status})`);
      setSvc((s) => ({ ...s, name: '', cmd: '', readyRegex: '' }));
      await refreshAll();
    } catch (err) { pushError('Start service failed', err); }
    finally { setSvc((s) => ({ ...s, starting: false })); }
  };

  const loadLogs = async (name: string) => {
    logsAbortRef.current?.abort();
    const ac = (logsAbortRef.current = new AbortController());
    setLogsTarget(name); setLoadingLogs(true);
    try {
      const res = await api.getServiceLogs(sandboxId, name, { tail: 200, auto_wake: isAdmin }, ac.signal);
      if (!ac.signal.aborted) setLogsData(res);
    } catch (err) { if (!ac.signal.aborted && !isAbortError(err)) pushError(`Failed to load logs for ${name}`, err); }
    finally { if (!ac.signal.aborted) setLoadingLogs(false); }
  };

  const handleStopService = async (name: string) => {
    try {
      await api.stopService(sandboxId, name);
      pushSuccess('Service stopped', name);
      if (logsTarget === name) { setLogsTarget(null); setLogsData(null); }
      await refreshAll();
    } catch (err) { pushError(`Stop service ${name} failed`, err); }
  };

  const activeSession = sessions.find((s) => s.session_id === selectedSid) ?? null;

  return (
    <div className="space-y-4">
      {loadError && <ErrorBanner message={loadError} onRetry={() => void refreshAll()} retryLabel={t('common.refresh')} />}

      <Card className="p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-emerald-500" />
            <div>
              <h3 className="text-sm font-semibold">{t('sessions.title')}</h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">{t('sessions.subtitle')}</p>
            </div>
          </div>
          <Btn onClick={() => void refreshAll()} disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> {t('common.refresh')}
          </Btn>
        </div>

        {isAdmin && (
          <form onSubmit={(e) => void handleCreateSession(e)} className="flex flex-wrap items-end gap-2 text-xs">
            <div>
              <label className="block text-[10px] uppercase text-slate-500 mb-1">Runtime Kind</label>
              <Select mono value={newKind} onChange={(e) => setNewKind(e.target.value as SessionKind)} className="!w-auto">
                <option value="shell">shell (/bin/sh)</option><option value="python">python (REPL)</option><option value="node">node (vm REPL)</option>
              </Select>
            </div>
            <div className="flex-1 min-w-[160px] max-w-xs">
              <label className="block text-[10px] uppercase text-slate-500 mb-1">Workdir</label>
              <Input mono value={newWorkdir} onChange={(e) => setNewWorkdir(e.target.value)} />
            </div>
            <Btn type="submit" variant="primary" disabled={creatingSession}>
              <Plus className="h-3.5 w-3.5" /> {creatingSession ? t('sessions.starting') : t('sessions.new')}
            </Btn>
          </form>
        )}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          <div className="lg:col-span-5 space-y-2">
            {sessions.length === 0 ? (
              <div className="rounded-xl border border-dashed border-hairline p-6 text-center text-xs text-slate-500">{t('sessions.empty')}</div>
            ) : sessions.map((s) => (
              <div
                key={s.session_id} role="button" tabIndex={0} aria-pressed={s.session_id === selectedSid}
                onClick={() => setSelectedSid(s.session_id)}
                onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSelectedSid(s.session_id); } }}
                className={`rounded-xl border p-3 text-xs cursor-pointer transition-colors ${s.session_id === selectedSid ? 'border-emerald-500/40 bg-emerald-500/8' : 'border-hairline hover:bg-slate-50 dark:hover:bg-slate-800/40'}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-mono font-semibold text-emerald-700 dark:text-emerald-400">{s.kind}</span>
                    <Badge pill tone={STATUS_TONE[s.status] ?? 'slate'} className="!text-[10px]">{s.status}</Badge>
                  </div>
                  {isAdmin && (
                    <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                      <button type="button" title="Send SIGINT" onClick={() => void handleInterrupt(s.session_id)} className="rounded p-1 text-amber-600 dark:text-amber-400 hover:bg-amber-500/15 cursor-pointer"><Zap className="h-3.5 w-3.5" /></button>
                      <button type="button" title="Close session" onClick={() => void handleCloseSession(s.session_id)} className="rounded p-1 text-rose-500 hover:bg-rose-500/15 cursor-pointer"><Trash2 className="h-3.5 w-3.5" /></button>
                    </div>
                  )}
                </div>
                <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                  <span>{s.session_id}</span><span>cwd={s.cwd}</span><span>runs={s.exec_count}</span><span>{formatRelativeTime(s.last_active_at)}</span>
                </div>
              </div>
            ))}
          </div>

          <div className="lg:col-span-7 rounded-xl border border-hairline bg-slate-50/50 dark:bg-[#0d1118] p-3 space-y-3">
            {!isAdmin ? (
              <div className="py-10 text-center text-xs text-slate-500">{t('role.readOnlyNotice')}</div>
            ) : !activeSession ? (
              <div className="py-10 text-center text-xs text-slate-500">Select or create a session to execute stateful code snippets.</div>
            ) : (
              <>
                <form onSubmit={(e) => void handleRunSnippet(e)} className="space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      Target: <strong>{activeSession.kind}</strong> ({activeSession.session_id}) · cwd=<code>{activeSession.cwd}</code>
                    </span>
                    <CheckBox checked={autoAttachImages} onChange={setAutoAttachImages} label="Auto-attach workspace charts" className="!text-[11px]" />
                  </div>
                  <Textarea
                    mono rows={4} value={codeInput} onChange={(e) => setCodeInput(e.target.value)}
                    onKeyDown={(e) => { if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && !runningCode && codeInput.trim()) { e.preventDefault(); void handleRunSnippet(e as unknown as React.FormEvent); } }}
                    placeholder="Enter code or shell command... (⌘/Ctrl+Enter to run)" spellCheck={false} className="bg-white dark:bg-[#0b0d12] p-2.5"
                  />
                  <div className="flex items-center justify-end gap-2">
                    <Btn variant="amber" onClick={() => void handleInterrupt(activeSession.session_id)}><Zap className="h-3.5 w-3.5" /> {t('sessions.interrupt')}</Btn>
                    <Btn type="submit" variant="primary" disabled={runningCode || !codeInput.trim()}><Play className="h-3.5 w-3.5" /> {runningCode ? t('sessions.running') : t('sessions.runSnippet')}</Btn>
                  </div>
                </form>

                {execErr && <ErrorBanner message={execErr} />}

                {lastExec && (
                  <div className="space-y-2 border-t border-hairline pt-2.5 text-xs">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500">
                      <span className={lastExec.exit_code === 0 && !lastExec.timed_out ? 'text-emerald-600 dark:text-emerald-400 font-semibold' : 'text-rose-600 dark:text-rose-400 font-semibold'}>
                        exit={lastExec.exit_code}{lastExec.timed_out ? ' (timed out)' : ''}
                      </span>
                      <span>cwd={lastExec.cwd}</span><span>{lastExec.duration_ms} ms</span>
                      {(lastExec.stdout_truncated || lastExec.stderr_truncated) && <Badge tone="amber" className="!text-[10px]">output truncated</Badge>}
                    </div>
                    {lastExec.stdout && <pre className="rounded-lg bg-[#0d1117] p-2.5 font-mono text-[11px] text-emerald-200 overflow-auto max-h-48 whitespace-pre-wrap">{lastExec.stdout}</pre>}
                    {lastExec.stderr && <pre className="rounded-lg bg-[#0d1117] p-2.5 font-mono text-[11px] text-rose-300 overflow-auto max-h-40 whitespace-pre-wrap">{lastExec.stderr}</pre>}
                    {lastExec.attached_images && lastExec.attached_images.length > 0 && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                        {lastExec.attached_images.map((img) => {
                          const safeSrc = buildSafeImageDataUrl(img.mime_type, img.data_base64);
                          return (
                            <div key={img.path} className="rounded-lg border border-hairline bg-white dark:bg-[#12161f] p-2 space-y-1">
                              <div className="font-mono text-[10px] text-slate-500 truncate">{img.path} ({img.mime_type}, {formatBytes(img.size_bytes)})</div>
                              {safeSrc ? (
                                <img src={safeSrc} alt={img.path} className="max-h-56 w-auto rounded border border-hairline mx-auto" />
                              ) : (
                                <div className="rounded border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2 font-mono text-[10px] text-slate-500">
                                  Inline preview disabled for MIME type <code>{img.mime_type}</code>
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </Card>

      <Card className="p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-sky-500" />
            <div>
              <h3 className="text-sm font-semibold">{t('services.title')}</h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">{t('services.subtitle')}</p>
            </div>
          </div>
          <span className="font-mono text-[11px] text-slate-500">{services.length} service(s)</span>
        </div>

        {isAdmin && (
          <form onSubmit={(e) => void handleStartService(e)} className="grid grid-cols-1 gap-2 sm:grid-cols-12 text-xs">
            <div className="sm:col-span-2"><label className="block text-[10px] uppercase text-slate-500 mb-1">Name</label><Input mono required value={svc.name} onChange={(e) => setSvc((s) => ({ ...s, name: e.target.value }))} placeholder="web-dev" /></div>
            <div className="sm:col-span-4"><label className="block text-[10px] uppercase text-slate-500 mb-1">Command (argv)</label><Input mono required value={svc.cmd} onChange={(e) => setSvc((s) => ({ ...s, cmd: e.target.value }))} placeholder="/bin/sh -c 'echo Listening on :3000; sleep 300'" /></div>
            <div className="sm:col-span-2"><label className="block text-[10px] uppercase text-slate-500 mb-1">Workdir</label><Input mono value={svc.workdir} onChange={(e) => setSvc((s) => ({ ...s, workdir: e.target.value }))} /></div>
            <div className="sm:col-span-2"><label className="block text-[10px] uppercase text-slate-500 mb-1">Ready Regex (opt)</label><Input mono value={svc.readyRegex} onChange={(e) => setSvc((s) => ({ ...s, readyRegex: e.target.value }))} placeholder="Listening on" /></div>
            <div className="sm:col-span-2 flex items-end">
              <Btn type="submit" disabled={svc.starting} className="w-full bg-sky-600 text-white hover:bg-sky-500 border-0"><Play className="h-3.5 w-3.5" /> {svc.starting ? 'Starting…' : t('services.start')}</Btn>
            </div>
          </form>
        )}

        {services.length === 0 ? (
          <div className="rounded-xl border border-dashed border-hairline p-6 text-center text-xs text-slate-500">{loading ? 'Loading services…' : t('services.empty')}</div>
        ) : (
          <div className="space-y-2">
            {services.map((s) => (
              <div key={s.name} className="rounded-xl border border-hairline bg-slate-50/60 dark:bg-slate-900/40 p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold">{s.name}</span>
                    <Badge pill tone={s.status === 'running' ? 'sky' : STATUS_TONE[s.status] ?? 'slate'} className="!text-[10px]">{s.status}</Badge>
                    <span className="font-mono text-[10px] text-slate-500">{s.log_lines} lines · {formatBytes(s.log_bytes)}</span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-600 dark:text-slate-400 truncate">{s.command.join(' ')}</div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <Btn size="xs" onClick={() => void loadLogs(s.name)}><ScrollText className="h-3.5 w-3.5 text-sky-500" /> {t('services.logs')}</Btn>
                  {isAdmin && <Btn size="xs" variant="dangerSoft" onClick={() => void handleStopService(s.name)}><Square className="h-3.5 w-3.5" /> {t('services.stop')}</Btn>}
                </div>
              </div>
            ))}
          </div>
        )}

        {logsTarget && (
          <div className="rounded-xl border border-hairline bg-[#0d1117] p-3 space-y-2 text-xs">
            <div className="flex items-center justify-between text-slate-300">
              <span className="font-mono font-semibold">Ring Logs: {logsTarget} {logsData ? `(${logsData.status}, next_seq=${logsData.next_seq}${logsData.truncated ? ', truncated' : ''})` : ''}</span>
              <button type="button" onClick={() => void loadLogs(logsTarget)} disabled={loadingLogs} className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[11px] hover:bg-slate-800 cursor-pointer">
                <RefreshCw className={`h-3 w-3 ${loadingLogs ? 'animate-spin' : ''}`} /> Refresh Logs
              </button>
            </div>
            <pre className="font-mono text-[11px] text-slate-200 overflow-auto max-h-60 whitespace-pre-wrap">
              {logsData && logsData.entries.length > 0 ? logsData.entries.map((e) => `[#${e.seq} ${e.stream}] ${e.line}`).join('\n') : loadingLogs ? 'Loading ring logs…' : '(no log lines yet)'}
            </pre>
          </div>
        )}
      </Card>
    </div>
  );
}
