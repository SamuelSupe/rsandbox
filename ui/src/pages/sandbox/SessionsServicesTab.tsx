import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Play,
  Plus,
  RefreshCw,
  ScrollText,
  Square,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../../api/client';
import type {
  ServiceInfo,
  ServiceLogsResponse,
  SessionExecResponse,
  SessionInfo,
  SessionKind,
} from '../../api/types';
import { useI18n } from '../../state/i18n';
import { useToast } from '../../state/toast';
import { formatBytes, formatRelativeTime } from '../../utils/format';

function splitCommandArgs(input: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (cur.length > 0) {
        out.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) out.push(cur);
  return out;
}

const SESSION_BADGE: Record<string, string> = {
  running: 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300',
  busy: 'border-amber-500/30 bg-amber-500/12 text-amber-700 dark:text-amber-300',
  exited: 'border-slate-500/30 bg-slate-500/12 text-slate-600 dark:text-slate-300',
  failed: 'border-rose-500/30 bg-rose-500/12 text-rose-700 dark:text-rose-300',
};

const SERVICE_BADGE: Record<string, string> = {
  ready: 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300',
  running: 'border-sky-500/30 bg-sky-500/12 text-sky-700 dark:text-sky-300',
  starting: 'border-amber-500/30 bg-amber-500/12 text-amber-700 dark:text-amber-300',
  exited: 'border-slate-500/30 bg-slate-500/12 text-slate-600 dark:text-slate-300',
  failed: 'border-rose-500/30 bg-rose-500/12 text-rose-700 dark:text-rose-300',
};

export function SessionsServicesTab({ sandboxId }: { sandboxId: string }) {
  const { t } = useI18n();
  const { pushError, pushSuccess } = useToast();

  // Sessions state
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [newKind, setNewKind] = useState<SessionKind>('shell');
  const [newWorkdir, setNewWorkdir] = useState('/workspace');
  const [creatingSession, setCreatingSession] = useState(false);

  const [selectedSid, setSelectedSid] = useState<string>('');
  const [codeInput, setCodeInput] = useState('');
  const [autoAttachImages, setAutoAttachImages] = useState(true);
  const [runningCode, setRunningCode] = useState(false);
  const [lastExec, setLastExec] = useState<SessionExecResponse | null>(null);
  const [execErr, setExecErr] = useState<string | null>(null);

  // Services state
  const [services, setServices] = useState<ServiceInfo[]>([]);
  const [loadingServices, setLoadingServices] = useState(false);
  const [svcName, setSvcName] = useState('');
  const [svcCmd, setSvcCmd] = useState('');
  const [svcWorkdir, setSvcWorkdir] = useState('/workspace');
  const [svcReadyRegex, setSvcReadyRegex] = useState('');
  const [startingSvc, setStartingSvc] = useState(false);

  const [logsTarget, setLogsTarget] = useState<string | null>(null);
  const [logsData, setLogsData] = useState<ServiceLogsResponse | null>(null);
  const [loadingLogs, setLoadingLogs] = useState(false);

  const refreshAbortRef = useRef<AbortController | null>(null);
  const logsAbortRef = useRef<AbortController | null>(null);

  const refreshAll = useCallback(async () => {
    refreshAbortRef.current?.abort();
    const ac = new AbortController();
    refreshAbortRef.current = ac;
    setLoadingSessions(true);
    setLoadingServices(true);
    try {
      const [sRes, svcRes] = await Promise.allSettled([
        api.listSessions(sandboxId, ac.signal),
        api.listServices(sandboxId, ac.signal),
      ]);
      if (ac.signal.aborted) return;
      const errors: string[] = [];
      if (sRes.status === 'fulfilled') {
        const safeSessions = Array.isArray(sRes.value) ? sRes.value : [];
        setSessions(safeSessions);
        setSelectedSid((prev) => {
          if (prev && safeSessions.some((s) => s.session_id === prev)) return prev;
          return safeSessions[0]?.session_id ?? '';
        });
      } else if (!isAbortError(sRes.reason)) {
        errors.push(`Sessions: ${describeError(sRes.reason)}`);
      }
      if (svcRes.status === 'fulfilled') {
        setServices(Array.isArray(svcRes.value) ? svcRes.value : []);
      } else if (!isAbortError(svcRes.reason)) {
        errors.push(`Services: ${describeError(svcRes.reason)}`);
      }
      setLoadError(errors.length > 0 ? errors.join(' · ') : null);
    } finally {
      if (!ac.signal.aborted) {
        setLoadingSessions(false);
        setLoadingServices(false);
      }
    }
  }, [sandboxId]);

  useEffect(() => {
    setSessions([]);
    setServices([]);
    setSelectedSid('');
    setLastExec(null);
    setExecErr(null);
    setLoadError(null);
    setLogsTarget(null);
    setLogsData(null);
    void refreshAll();
    return () => {
      refreshAbortRef.current?.abort();
      logsAbortRef.current?.abort();
    };
  }, [sandboxId, refreshAll]);

  const handleCreateSession = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreatingSession(true);
    try {
      const info = await api.createSession(sandboxId, {
        kind: newKind,
        workdir: newWorkdir.trim() || '/workspace',
      });
      pushSuccess('Session started', `${info.kind} (${info.session_id})`);
      setSelectedSid(info.session_id);
      if (!codeInput.trim()) {
        setCodeInput(
          newKind === 'python'
            ? 'x = 41\nprint(f"ready: {x + 1}")'
            : newKind === 'node'
              ? 'globalThis.counter = (globalThis.counter ?? 0) + 1;\nconsole.log("counter:", globalThis.counter);'
              : 'pwd && ls -la /workspace',
        );
      }
      await refreshAll();
    } catch (err) {
      pushError('Create session failed', err);
    } finally {
      setCreatingSession(false);
    }
  };

  const handleRunSnippet = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedSid || !codeInput.trim()) return;
    setRunningCode(true);
    setExecErr(null);
    try {
      const res = await api.execSession(sandboxId, selectedSid, {
        code: codeInput,
        auto_attach_images: autoAttachImages,
      });
      setLastExec(res);
      await refreshAll();
    } catch (err) {
      setExecErr(describeError(err));
      pushError('Session execution failed', err);
    } finally {
      setRunningCode(false);
    }
  };

  const handleInterrupt = async (sid: string) => {
    try {
      await api.interruptSession(sandboxId, sid);
      pushSuccess('Interrupt sent (SIGINT)', sid);
    } catch (err) {
      pushError('Interrupt failed', err);
    }
  };

  const handleCloseSession = async (sid: string) => {
    try {
      await api.closeSession(sandboxId, sid);
      pushSuccess('Session closed', sid);
      if (selectedSid === sid) {
        setSelectedSid('');
        setLastExec(null);
      }
      await refreshAll();
    } catch (err) {
      pushError('Close session failed', err);
    }
  };

  const handleStartService = async (e: React.FormEvent) => {
    e.preventDefault();
    const name = svcName.trim();
    const cmd = splitCommandArgs(svcCmd.trim());
    if (!name || cmd.length === 0) return;
    setStartingSvc(true);
    try {
      const info = await api.startService(sandboxId, {
        name,
        command: cmd,
        workdir: svcWorkdir.trim() || '/workspace',
        ...(svcReadyRegex.trim()
          ? { ready_regex: svcReadyRegex.trim(), wait_ready_ms: 8000 }
          : {}),
      });
      pushSuccess('Service started', `${info.name} (${info.status})`);
      setSvcName('');
      setSvcCmd('');
      setSvcReadyRegex('');
      await refreshAll();
    } catch (err) {
      pushError('Start service failed', err);
    } finally {
      setStartingSvc(false);
    }
  };

  const loadLogs = async (name: string) => {
    logsAbortRef.current?.abort();
    const ac = new AbortController();
    logsAbortRef.current = ac;
    setLogsTarget(name);
    setLoadingLogs(true);
    try {
      const res = await api.getServiceLogs(sandboxId, name, { tail: 200 }, ac.signal);
      if (!ac.signal.aborted) setLogsData(res);
    } catch (err) {
      if (!ac.signal.aborted && !isAbortError(err)) {
        pushError(`Failed to load logs for ${name}`, err);
      }
    } finally {
      if (!ac.signal.aborted) setLoadingLogs(false);
    }
  };

  const handleStopService = async (name: string) => {
    try {
      await api.stopService(sandboxId, name);
      pushSuccess('Service stopped', name);
      if (logsTarget === name) {
        setLogsTarget(null);
        setLogsData(null);
      }
      await refreshAll();
    } catch (err) {
      pushError(`Stop service ${name} failed`, err);
    }
  };

  const activeSession = sessions.find((s) => s.session_id === selectedSid) ?? null;

  return (
    <div className="space-y-4">
      {loadError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-700 dark:text-rose-300 flex flex-wrap items-center justify-between gap-2"
        >
          <span className="inline-flex items-center gap-2 min-w-0">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span className="break-words">{loadError}</span>
          </span>
          <button
            type="button"
            onClick={() => void refreshAll()}
            className="inline-flex items-center gap-1 rounded-md bg-rose-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-rose-500 cursor-pointer"
          >
            <RefreshCw className="h-3 w-3" />
            {t('common.refresh')}
          </button>
        </div>
      )}

      {/* Section 1: Persistent Execution Sessions */}
      <div className="surface-card rounded-xl p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-emerald-500" />
            <div>
              <h3 className="text-sm font-semibold">{t('sessions.title')}</h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {t('sessions.subtitle')}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void refreshAll()}
            disabled={loadingSessions}
            className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2.5 py-1 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingSessions ? 'animate-spin' : ''}`} />
            {t('common.refresh')}
          </button>
        </div>

        {/* Create Session Bar */}
        <form onSubmit={(e) => void handleCreateSession(e)} className="flex flex-wrap items-end gap-2 text-xs">
          <div>
            <label className="block text-[10px] uppercase text-slate-500 mb-1">Runtime Kind</label>
            <select
              value={newKind}
              onChange={(e) => setNewKind(e.target.value as SessionKind)}
              className="rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
            >
              <option value="shell">shell (/bin/sh)</option>
              <option value="python">python (REPL)</option>
              <option value="node">node (vm REPL)</option>
            </select>
          </div>
          <div className="flex-1 min-w-[160px] max-w-xs">
            <label className="block text-[10px] uppercase text-slate-500 mb-1">Workdir</label>
            <input
              value={newWorkdir}
              onChange={(e) => setNewWorkdir(e.target.value)}
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={creatingSession}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            {creatingSession ? t('sessions.starting') : t('sessions.new')}
          </button>
        </form>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
          {/* Active Sessions List */}
          <div className="lg:col-span-5 space-y-2">
            {sessions.length === 0 ? (
              <div className="rounded-xl border border-dashed border-hairline p-6 text-center text-xs text-slate-500">
                {t('sessions.empty')}
              </div>
            ) : (
              sessions.map((s) => {
                const selected = s.session_id === selectedSid;
                return (
                  <div
                    key={s.session_id}
                    role="button"
                    tabIndex={0}
                    aria-pressed={selected}
                    onClick={() => setSelectedSid(s.session_id)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedSid(s.session_id);
                      }
                    }}
                    className={`rounded-xl border p-3 text-xs cursor-pointer transition-colors ${
                      selected
                        ? 'border-emerald-500/40 bg-emerald-500/8'
                        : 'border-hairline hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                          {s.kind}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${
                            SESSION_BADGE[s.status] ?? ''
                          }`}
                        >
                          {s.status}
                        </span>
                      </div>
                      <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          title="Send SIGINT"
                          onClick={() => void handleInterrupt(s.session_id)}
                          className="rounded p-1 text-amber-600 dark:text-amber-400 hover:bg-amber-500/15 cursor-pointer"
                        >
                          <Zap className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          title="Close session"
                          onClick={() => void handleCloseSession(s.session_id)}
                          className="rounded p-1 text-rose-500 hover:bg-rose-500/15 cursor-pointer"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                      <span>{s.session_id}</span>
                      <span>cwd={s.cwd}</span>
                      <span>runs={s.exec_count}</span>
                      <span>{formatRelativeTime(s.last_active_at)}</span>
                    </div>
                  </div>
                );
              })
            )}
          </div>

          {/* Code Snippet Runner */}
          <div className="lg:col-span-7 rounded-xl border border-hairline bg-slate-50/50 dark:bg-[#0d1118] p-3 space-y-3">
            {!activeSession ? (
              <div className="py-10 text-center text-xs text-slate-500">
                Select or create a session to execute stateful code snippets.
              </div>
            ) : (
              <>
                <form onSubmit={(e) => void handleRunSnippet(e)} className="space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      Target: <strong>{activeSession.kind}</strong> ({activeSession.session_id}) · cwd=
                      <code>{activeSession.cwd}</code>
                    </span>
                    <label className="inline-flex items-center gap-1.5 text-[11px] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={autoAttachImages}
                        onChange={(e) => setAutoAttachImages(e.target.checked)}
                      />
                      Auto-attach workspace charts
                    </label>
                  </div>
                  <textarea
                    rows={4}
                    value={codeInput}
                    onChange={(e) => setCodeInput(e.target.value)}
                    onKeyDown={(e) => {
                      if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && !runningCode && codeInput.trim()) {
                        e.preventDefault();
                        void handleRunSnippet(e as unknown as React.FormEvent);
                      }
                    }}
                    placeholder="Enter code or shell command... (⌘/Ctrl+Enter to run)"
                    spellCheck={false}
                    className="w-full rounded-lg border border-hairline bg-white dark:bg-[#0b0d12] p-2.5 font-mono text-xs focus:border-emerald-500 focus:outline-none"
                  />
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => void handleInterrupt(activeSession.session_id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-amber-500/35 px-2.5 py-1 text-amber-700 dark:text-amber-300 hover:bg-amber-500/10 cursor-pointer"
                    >
                      <Zap className="h-3.5 w-3.5" /> {t('sessions.interrupt')}
                    </button>
                    <button
                      type="submit"
                      disabled={runningCode || !codeInput.trim()}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
                    >
                      <Play className="h-3.5 w-3.5" />
                      {runningCode ? t('sessions.running') : t('sessions.runSnippet')}
                    </button>
                  </div>
                </form>

                {execErr && (
                  <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
                    <AlertTriangle className="h-4 w-4 shrink-0" />
                    <span className="break-words">{execErr}</span>
                  </div>
                )}

                {lastExec && (
                  <div className="space-y-2 border-t border-hairline pt-2.5 text-xs">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500">
                      <span
                        className={
                          lastExec.exit_code === 0 && !lastExec.timed_out
                            ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                            : 'text-rose-600 dark:text-rose-400 font-semibold'
                        }
                      >
                        exit={lastExec.exit_code}
                        {lastExec.timed_out ? ' (timed out)' : ''}
                      </span>
                      <span>cwd={lastExec.cwd}</span>
                      <span>{lastExec.duration_ms} ms</span>
                      {(lastExec.stdout_truncated || lastExec.stderr_truncated) && (
                        <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-700 dark:text-amber-300">
                          output truncated
                        </span>
                      )}
                    </div>
                    {lastExec.stdout && (
                      <pre className="rounded-lg bg-[#0d1117] p-2.5 font-mono text-[11px] text-emerald-200 overflow-auto max-h-48 whitespace-pre-wrap">
                        {lastExec.stdout}
                      </pre>
                    )}
                    {lastExec.stderr && (
                      <pre className="rounded-lg bg-[#0d1117] p-2.5 font-mono text-[11px] text-rose-300 overflow-auto max-h-40 whitespace-pre-wrap">
                        {lastExec.stderr}
                      </pre>
                    )}
                    {lastExec.attached_images && lastExec.attached_images.length > 0 && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
                        {lastExec.attached_images.map((img) => (
                          <div key={img.path} className="rounded-lg border border-hairline bg-white dark:bg-[#12161f] p-2 space-y-1">
                            <div className="font-mono text-[10px] text-slate-500 truncate">
                              {img.path} ({formatBytes(img.size_bytes)})
                            </div>
                            <img
                              src={`data:${img.mime_type};base64,${img.data_base64}`}
                              alt={img.path}
                              className="max-h-56 w-auto rounded border border-hairline mx-auto"
                            />
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      </div>

      {/* Section 2: Managed Background Services */}
      <div className="surface-card rounded-xl p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-sky-500" />
            <div>
              <h3 className="text-sm font-semibold">{t('services.title')}</h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {t('services.subtitle')}
              </p>
            </div>
          </div>
          <span className="font-mono text-[11px] text-slate-500">
            {services.length} service(s)
          </span>
        </div>

        <form onSubmit={(e) => void handleStartService(e)} className="grid grid-cols-1 gap-2 sm:grid-cols-12 text-xs">
          <div className="sm:col-span-2">
            <label className="block text-[10px] uppercase text-slate-500 mb-1">Name</label>
            <input
              required
              value={svcName}
              onChange={(e) => setSvcName(e.target.value)}
              placeholder="web-dev"
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
            />
          </div>
          <div className="sm:col-span-4">
            <label className="block text-[10px] uppercase text-slate-500 mb-1">Command (argv)</label>
            <input
              required
              value={svcCmd}
              onChange={(e) => setSvcCmd(e.target.value)}
              placeholder="/bin/sh -c 'echo Listening on :3000; sleep 300'"
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
            />
          </div>
          <div className="sm:col-span-2">
            <label className="block text-[10px] uppercase text-slate-500 mb-1">Workdir</label>
            <input
              value={svcWorkdir}
              onChange={(e) => setSvcWorkdir(e.target.value)}
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
            />
          </div>
          <div className="sm:col-span-2">
            <label className="block text-[10px] uppercase text-slate-500 mb-1">Ready Regex (opt)</label>
            <input
              value={svcReadyRegex}
              onChange={(e) => setSvcReadyRegex(e.target.value)}
              placeholder="Listening on"
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
            />
          </div>
          <div className="sm:col-span-2 flex items-end">
            <button
              type="submit"
              disabled={startingSvc}
              className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-sky-600 px-3 py-1.5 font-medium text-white hover:bg-sky-500 disabled:opacity-50 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" />
              {startingSvc ? 'Starting…' : 'Start Service'}
            </button>
          </div>
        </form>

        {services.length === 0 ? (
          <div className="rounded-xl border border-dashed border-hairline p-6 text-center text-xs text-slate-500">
            {loadingServices ? 'Loading services…' : 'No background services running in this sandbox.'}
          </div>
        ) : (
          <div className="space-y-2">
            {services.map((svc) => (
              <div
                key={svc.name}
                className="rounded-xl border border-hairline bg-slate-50/60 dark:bg-slate-900/40 p-3 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold">{svc.name}</span>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${
                        SERVICE_BADGE[svc.status] ?? ''
                      }`}
                    >
                      {svc.status}
                    </span>
                    <span className="font-mono text-[10px] text-slate-500">
                      {svc.log_lines} lines · {formatBytes(svc.log_bytes)}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-600 dark:text-slate-400 truncate">
                    {svc.command.join(' ')}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => void loadLogs(svc.name)}
                    className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2.5 py-1 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <ScrollText className="h-3.5 w-3.5 text-sky-500" />
                    Logs
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleStopService(svc.name)}
                    className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                  >
                    <Square className="h-3.5 w-3.5" />
                    Stop
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {logsTarget && (
          <div className="rounded-xl border border-hairline bg-[#0d1117] p-3 space-y-2 text-xs">
            <div className="flex items-center justify-between text-slate-300">
              <span className="font-mono font-semibold">
                Ring Logs: {logsTarget}{' '}
                {logsData
                  ? `(${logsData.status}, next_seq=${logsData.next_seq}${logsData.truncated ? ', truncated' : ''})`
                  : ''}
              </span>
              <button
                type="button"
                onClick={() => void loadLogs(logsTarget)}
                disabled={loadingLogs}
                className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[11px] hover:bg-slate-800 cursor-pointer"
              >
                <RefreshCw className={`h-3 w-3 ${loadingLogs ? 'animate-spin' : ''}`} />
                Refresh Logs
              </button>
            </div>
            <pre className="font-mono text-[11px] text-slate-200 overflow-auto max-h-60 whitespace-pre-wrap">
              {logsData && logsData.entries.length > 0
                ? logsData.entries
                    .map((e) => `[#${e.seq} ${e.stream}] ${e.line}`)
                    .join('\n')
                : loadingLogs
                  ? 'Loading ring logs…'
                  : '(no log lines yet)'}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
