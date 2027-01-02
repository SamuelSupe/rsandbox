import React, { Suspense, lazy, useEffect, useRef, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Clock, Copy, Cpu, Download, Flame, History, Play, RotateCcw, Square, Terminal, Trash2 } from 'lucide-react';
import { api } from '../../api/client';
import type { ExecResourceUsage, ExecStreamEvent } from '../../api/types';
import { useToast } from '../../state/toast';
import { AnsiText, stripAnsi } from '../../components/AnsiOutput';
import { Btn, Card, CheckBox, Field, Input, ModeToggle, Tabs, Textarea } from '../../components/ui';
import { copyToClipboard, triggerBrowserDownload } from '../../utils/fileOps';
import { formatBytes, formatDurationMs, formatMicros } from '../../utils/format';
import { parseKvLines } from '../../utils/kv';

const PtyTerminalPane = lazy(() => import('./PtyTerminalPane').then((m) => ({ default: m.PtyTerminalPane })));

interface OutputLine { id: number; stream: 'meta' | 'stdout' | 'stderr' | 'error'; text: string; }
interface ExitSummary {
  exec_id: string; exit_code: number | null; signal: number | null; timed_out: boolean;
  oom_killed: boolean; duration_ms: number; sync_revision?: number | null; resource_usage?: ExecResourceUsage | null;
}
interface ExecSessionRun { id: number; command: string; mode: 'shell' | 'argv'; startedAt: string; exit: ExitSummary | null; output: OutputLine[]; }

let lineSeq = 1, runSeq = 1;

export function ExecConsoleTab({ sandboxId, onExecFinished }: { sandboxId: string; onExecFinished: () => Promise<void> }) {
  const { pushError } = useToast();
  const [consoleType, setConsoleType] = useState<'stream' | 'pty'>('stream');
  const [mode, setMode] = useState<'shell' | 'argv'>('shell');
  const [cmdInput, setCmdInput] = useState('uname -a && pwd && ls -la /workspace');
  const [opts, setOpts] = useState({ workdir: '/workspace', timeoutMs: '30000', autoWake: true, show: false, stdin: '', env: '' });

  const [running, setRunning] = useState(false);
  const [activeExecId, setActiveExecId] = useState<string | null>(null);
  const [lines, setLines] = useState<OutputLine[]>([]);
  const [lastExit, setLastExit] = useState<ExitSummary | null>(null);
  const [runs, setRuns] = useState<ExecSessionRun[]>([]);
  const [copiedOut, setCopiedOut] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const outEndRef = useRef<HTMLDivElement | null>(null);
  const sbxIdRef = useRef(sandboxId);
  sbxIdRef.current = sandboxId;

  useEffect(() => { outEndRef.current?.scrollIntoView({ behavior: 'auto' }); }, [lines]);
  useEffect(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setRunning(false);
    setActiveExecId(null);
    setLines([]);
    setLastExit(null);
    setRuns([]);
    return () => {
      abortRef.current?.abort();
      abortRef.current = null;
    };
  }, [sandboxId]);

  const buildCommand = (): string[] => {
    if (mode === 'shell') return ['/bin/sh', '-c', cmdInput];
    try { const p = JSON.parse(cmdInput); if (Array.isArray(p) && p.every((x) => typeof x === 'string')) return p; } catch { /* fallback */ }
    return cmdInput.trim().split(/\s+/).filter(Boolean);
  };

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (running || abortRef.current) return;
    const command = buildCommand();
    if (command.length === 0) return;

    const targetId = sandboxId;
    const ac = (abortRef.current = new AbortController());
    setRunning(true); setActiveExecId(null); setLastExit(null);
    const runId = runSeq++, startedAt = new Date().toLocaleTimeString(), runOutput: OutputLine[] = [];
    let runExit: ExitSummary | null = null;
    const isStale = () => ac.signal.aborted || sbxIdRef.current !== targetId;
    const pushLine = (stream: OutputLine['stream'], text: string) => {
      if (sbxIdRef.current !== targetId) return;
      const item: OutputLine = { id: lineSeq++, stream, text };
      runOutput.push(item);
      setLines((p) => [...p.slice(-1500), item]);
    };

    pushLine('meta', `$ ${mode === 'shell' ? cmdInput : JSON.stringify(command)}`);
    try {
      await api.execStream(targetId, {
        command, workdir: opts.workdir.trim() || '/workspace', timeout_ms: Number(opts.timeoutMs) || 30_000, auto_wake: opts.autoWake,
        ...(opts.stdin ? { stdin: opts.stdin } : {}),
        ...(opts.env.trim() ? { env: parseKvLines(opts.env) } : {}),
      }, (ev: ExecStreamEvent) => {
        if (isStale()) return;
        if (ev.event === 'started') { setActiveExecId(ev.exec_id); pushLine('meta', `[started exec=${ev.exec_id} node=${ev.node_id} epoch=${ev.lease_epoch}]`); }
        else if (ev.event === 'stdout' || ev.event === 'stderr') pushLine(ev.event, ev.data);
        else if (ev.event === 'exit') {
          runExit = { exec_id: ev.exec_id, exit_code: ev.exit_code, signal: ev.signal, timed_out: ev.timed_out, oom_killed: Boolean(ev.oom_killed || ev.resource_usage?.oom_killed), duration_ms: ev.duration_ms, sync_revision: ev.sync_revision, resource_usage: ev.resource_usage };
          setLastExit(runExit);
          pushLine('meta', `[exit code=${ev.exit_code ?? 'null'} signal=${ev.signal ?? 'none'} duration=${ev.duration_ms}ms]`);
        } else if (ev.event === 'error') pushLine('error', `[error ${ev.code}] ${ev.message}`);
      }, ac.signal);
      if (!isStale()) void onExecFinished();
    } catch (err) {
      if (sbxIdRef.current === targetId) {
        if ((err as Error)?.name === 'AbortError') pushLine('meta', '[stream aborted by client]');
        else { pushLine('error', `[request error] ${err instanceof Error ? err.message : String(err)}`); pushError('Exec failed', err); }
      }
    } finally {
      if (sbxIdRef.current === targetId) {
        setRuns((p) => [{ id: runId, command: cmdInput, mode, startedAt, exit: runExit, output: runOutput.slice(-400) }, ...p].slice(0, 20));
      }
      if (abortRef.current === ac) {
        if (sbxIdRef.current === targetId) { setRunning(false); setActiveExecId(null); }
        abortRef.current = null;
      }
    }
  };

  const handleStop = async () => {
    const execution = abortRef.current;
    if (activeExecId) {
      try {
        const { killed } = await api.killExec(sandboxId, activeExecId);
        const text = killed ? `[stop requested for ${activeExecId}]` : `[exec ${activeExecId} is no longer active]`;
        setLines((p) => [...p, { id: lineSeq++, stream: 'meta', text }]);
      }
      catch { /* fallback */ }
    }
    execution?.abort();
  };

  const plainOut = () => lines.map((l) => (l.stream === 'meta' || l.stream === 'error' ? `${l.text}\n` : stripAnsi(l.text))).join('');
  const handleCopy = () => {
    const text = plainOut();
    if (!text) return;
    void copyToClipboard(text).then((ok) => {
      if (!ok) return;
      setCopiedOut(true);
      window.setTimeout(() => setCopiedOut(false), 1500);
    });
  };
  const handleDownload = () => {
    const text = plainOut();
    if (!text) return;
    triggerBrowserDownload(new Blob([text], { type: 'text/plain;charset=utf-8' }), `rsandbox-${sandboxId}-exec-${Date.now()}.log`);
  };

  return (
    <div className="space-y-3">
      <Tabs value={consoleType} onChange={setConsoleType} ariaLabel="Console mode" tabs={[
        { id: 'stream', label: 'Command Stream (NDJSON)', icon: <Play className="h-3.5 w-3.5" /> },
        { id: 'pty', label: 'Interactive Terminal (PTY)', icon: <Terminal className="h-3.5 w-3.5" /> },
      ]} />

      {consoleType === 'pty' ? (
        <Suspense fallback={<Card className="p-8 text-center text-xs font-mono text-slate-500">Loading interactive PTY terminal…</Card>}>
          <PtyTerminalPane sandboxId={sandboxId} onSessionClosed={onExecFinished} />
        </Suspense>
      ) : (
        <>
          <form onSubmit={(e) => void handleRun(e)} className="surface-card rounded-xl p-3.5 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <ModeToggle value={mode} onChange={setMode} options={[{ value: 'shell', label: 'Shell (/bin/sh -c)' }, { value: 'argv', label: 'Direct Argv' }]} />
              <div className="flex items-center gap-3">
                <CheckBox checked={opts.autoWake} onChange={(autoWake) => setOpts((o) => ({ ...o, autoWake }))} label="Auto-wake" className="text-slate-500 dark:text-slate-400" />
                <button type="button" onClick={() => setOpts((o) => ({ ...o, show: !o.show }))} className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer">
                  {opts.show ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />} Options
                </button>
              </div>
            </div>

            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
              <div className="relative flex-1 min-w-[200px]">
                <Terminal className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-emerald-500" />
                <input
                  type="text" aria-label="Command to execute inside sandbox" value={cmdInput} onChange={(e) => setCmdInput(e.target.value)}
                  disabled={running}
                  placeholder={mode === 'shell' ? 'echo hello && ls -la /workspace' : '["/bin/echo", "hello"] or /bin/echo hello'}
                  className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] pl-9 pr-3 py-2 font-mono text-xs focus:border-emerald-500 focus:outline-none disabled:opacity-60"
                />
              </div>
              {running
                ? <Btn variant="danger" size="md" onClick={() => void handleStop()} className="py-2"><Square className="h-3.5 w-3.5" /> Kill</Btn>
                : <Btn type="submit" variant="primary" size="md" disabled={!cmdInput.trim()} className="py-2"><Play className="h-3.5 w-3.5" /> Run Stream</Btn>}
            </div>

            {opts.show && (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 pt-2 border-t border-hairline">
                <Field label="Workdir"><Input mono value={opts.workdir} onChange={(e) => setOpts((o) => ({ ...o, workdir: e.target.value }))} /></Field>
                <Field label="Timeout (ms)"><Input mono type="number" min={100} value={opts.timeoutMs} onChange={(e) => setOpts((o) => ({ ...o, timeoutMs: e.target.value }))} /></Field>
                <Field label="Stdin (optional)"><Input mono value={opts.stdin} onChange={(e) => setOpts((o) => ({ ...o, stdin: e.target.value }))} /></Field>
                <Field label="Per-exec Env (KEY=VALUE per line)" className="sm:col-span-3"><Textarea mono rows={2} value={opts.env} onChange={(e) => setOpts((o) => ({ ...o, env: e.target.value }))} /></Field>
              </div>
            )}
          </form>

          <div className="rounded-xl border border-[#1f2633] bg-[#090c12] text-[#e2e8f0] overflow-hidden shadow-lg">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2633] bg-[#0f131b] px-3.5 py-2 text-[11px] font-mono">
              <div className="flex items-center gap-2">
                <span className={`h-2 w-2 rounded-full ${running ? 'bg-amber-400 animate-pulse' : 'bg-emerald-500'}`} />
                <span className="text-slate-400">NDJSON Stream · ANSI ({running ? `running ${activeExecId ?? ''}` : 'idle'})</span>
              </div>
              <div className="flex items-center gap-3">
                <button type="button" disabled={lines.length === 0} onClick={handleCopy} className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 disabled:opacity-40 cursor-pointer">
                  {copiedOut ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />} {copiedOut ? 'Copied' : 'Copy'}
                </button>
                <button type="button" disabled={lines.length === 0} onClick={handleDownload} className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 disabled:opacity-40 cursor-pointer"><Download className="h-3 w-3" /> Log</button>
                <button type="button" onClick={() => { setLines([]); setLastExit(null); }} className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 cursor-pointer"><Trash2 className="h-3 w-3" /> Clear</button>
              </div>
            </div>

            <div className="h-[340px] overflow-y-auto p-3.5 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
              {lines.length === 0 ? (
                <div className="text-slate-500">Ready. Streaming output from <code>POST /v1/sandboxes/{sandboxId}/exec/stream</code> appears here with ANSI color rendering.</div>
              ) : lines.map((l) => (
                <span key={l.id} className={l.stream === 'stderr' ? 'text-rose-400' : l.stream === 'error' ? 'block text-rose-300 font-semibold' : l.stream === 'meta' ? 'block text-slate-500 my-1' : 'text-slate-100'}>
                  {l.stream === 'stdout' || l.stream === 'stderr' ? <AnsiText text={l.text} /> : l.text}
                </span>
              ))}
              <div ref={outEndRef} />
            </div>

            {lastExit && (
              <div className="border-t border-[#1f2633] bg-[#0f131b] px-3.5 py-2.5 flex flex-wrap items-center gap-2.5 text-[11px] font-mono">
                <span className={`rounded px-2 py-0.5 font-semibold border ${lastExit.oom_killed || lastExit.timed_out || lastExit.exit_code !== 0 ? 'bg-rose-500/20 text-rose-300 border-rose-500/30' : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30'}`}>
                  exit={lastExit.exit_code ?? 'null'}{lastExit.signal ? ` sig=${lastExit.signal}` : ''}{lastExit.timed_out ? ' TIMED_OUT' : ''}
                </span>
                {lastExit.oom_killed && <span className="inline-flex items-center gap-1 rounded bg-rose-600/30 border border-rose-500/50 px-2 py-0.5 text-rose-200 font-semibold"><Flame className="h-3 w-3" /> OOM KILLED</span>}
                <span className="inline-flex items-center gap-1 text-slate-400"><Clock className="h-3 w-3" /> {formatDurationMs(lastExit.duration_ms)}</span>
                {lastExit.resource_usage?.cgroup_enforced && (
                  <>
                    <span className="inline-flex items-center gap-1 text-emerald-400"><Cpu className="h-3 w-3" /> CPU {formatMicros(lastExit.resource_usage.cpu_usage_us)}</span>
                    {lastExit.resource_usage.memory_peak_bytes !== undefined && <span className="text-sky-300">Peak RAM {formatBytes(lastExit.resource_usage.memory_peak_bytes)}</span>}
                    {lastExit.resource_usage.pids_peak !== undefined && <span className="text-slate-300">Peak PIDs {lastExit.resource_usage.pids_peak}</span>}
                    {lastExit.resource_usage.cpu_throttled_us ? <span className="text-amber-300">Throttled {formatMicros(lastExit.resource_usage.cpu_throttled_us)}</span> : null}
                  </>
                )}
              </div>
            )}
          </div>

          {runs.length > 0 && (
            <Card className="overflow-hidden text-xs">
              <div className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] px-3.5 py-2 flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 font-semibold text-[11px] uppercase tracking-wider text-slate-500"><History className="h-3.5 w-3.5 text-emerald-500" /> Session Execution History ({runs.length})</span>
                <button type="button" onClick={() => setRuns([])} className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer">Clear History</button>
              </div>
              <div className="divide-y divide-slate-200/60 dark:divide-slate-800/70 max-h-56 overflow-y-auto">
                {runs.map((r) => (
                  <div key={r.id} className="px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <button type="button" onClick={() => { setLines(r.output); setLastExit(r.exit); }} className="flex-1 min-w-[180px] text-left font-mono text-[11px] truncate hover:text-emerald-600 dark:hover:text-emerald-400 cursor-pointer" title="Inspect output of this execution">
                      <span className="text-slate-400 mr-2">{r.startedAt}</span>{r.command}
                    </button>
                    <div className="flex items-center gap-2 font-mono text-[10px] shrink-0">
                      {r.exit ? (
                        <>
                          <span className={`rounded px-1.5 py-0.5 ${r.exit.oom_killed || r.exit.timed_out || r.exit.exit_code !== 0 ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400' : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'}`}>
                            exit={r.exit.exit_code ?? 'null'}{r.exit.oom_killed ? ' OOM' : ''}
                          </span>
                          <span className="text-slate-500">{formatDurationMs(r.exit.duration_ms)}</span>
                          {r.exit.resource_usage?.memory_peak_bytes !== undefined && <span className="text-sky-600 dark:text-sky-400">{formatBytes(r.exit.resource_usage.memory_peak_bytes)}</span>}
                        </>
                      ) : <span className="text-slate-400">aborted</span>}
                      <button type="button" onClick={() => { setMode(r.mode); setCmdInput(r.command); }} title="Load command into input" className="rounded border border-hairline p-1 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"><RotateCcw className="h-3 w-3" /></button>
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
