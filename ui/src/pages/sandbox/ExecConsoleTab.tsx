import React, { useEffect, useRef, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Cpu,
  Download,
  Flame,
  History,
  Play,
  RotateCcw,
  Square,
  Terminal,
  Trash2,
} from 'lucide-react';
import { api } from '../../api/client';
import type { ExecResourceUsage, ExecStreamEvent } from '../../api/types';
import { useToast } from '../../state/toast';
import { AnsiText, stripAnsi } from '../../components/AnsiOutput';
import { PtyTerminalPane } from './PtyTerminalPane';
import { formatBytes, formatDurationMs, formatMicros } from '../../utils/format';

interface OutputLine {
  id: number;
  stream: 'meta' | 'stdout' | 'stderr' | 'error';
  text: string;
}

interface ExitSummary {
  exec_id: string;
  exit_code: number | null;
  signal: number | null;
  timed_out: boolean;
  oom_killed: boolean;
  duration_ms: number;
  sync_revision?: number | null;
  resource_usage?: ExecResourceUsage | null;
}

interface ExecSessionRun {
  id: number;
  command: string;
  mode: 'shell' | 'argv';
  startedAt: string;
  exit: ExitSummary | null;
  output: OutputLine[];
}

let lineSeq = 1;
let runSeq = 1;

export function ExecConsoleTab({
  sandboxId,
  onExecFinished,
}: {
  sandboxId: string;
  onExecFinished: () => Promise<void>;
}) {
  const { pushError } = useToast();

  const [consoleType, setConsoleType] = useState<'stream' | 'pty'>('stream');

  const [mode, setMode] = useState<'shell' | 'argv'>('shell');
  const [cmdInput, setCmdInput] = useState('uname -a && pwd && ls -la /workspace');
  const [workdir, setWorkdir] = useState('/workspace');
  const [timeoutMs, setTimeoutMs] = useState('30000');
  const [autoWake, setAutoWake] = useState(true);
  const [showOptions, setShowOptions] = useState(false);
  const [stdinText, setStdinText] = useState('');
  const [envText, setEnvText] = useState('');

  const [running, setRunning] = useState(false);
  const [activeExecId, setActiveExecId] = useState<string | null>(null);
  const [lines, setLines] = useState<OutputLine[]>([]);
  const [lastExit, setLastExit] = useState<ExitSummary | null>(null);
  const [runs, setRuns] = useState<ExecSessionRun[]>([]);
  const [copiedOut, setCopiedOut] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const outEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    outEndRef.current?.scrollIntoView({ behavior: 'auto' });
  }, [lines]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const buildCommand = (): string[] => {
    if (mode === 'shell') {
      return ['/bin/sh', '-c', cmdInput];
    }
    try {
      const parsed = JSON.parse(cmdInput);
      if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string')) {
        return parsed;
      }
    } catch {
      // fall back to whitespace split
    }
    return cmdInput.trim().split(/\s+/).filter(Boolean);
  };

  const parseEnv = (): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const raw of envText.split('\n')) {
      const line = raw.trim();
      if (!line) continue;
      const eq = line.indexOf('=');
      if (eq > 0) out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
    }
    return out;
  };

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    const command = buildCommand();
    if (command.length === 0) return;

    const ac = new AbortController();
    abortRef.current = ac;
    setRunning(true);
    setActiveExecId(null);
    setLastExit(null);

    const runId = runSeq++;
    const startedAt = new Date().toLocaleTimeString();
    const runOutput: OutputLine[] = [];
    let runExit: ExitSummary | null = null;

    const pushLine = (stream: OutputLine['stream'], text: string) => {
      const item: OutputLine = { id: lineSeq++, stream, text };
      runOutput.push(item);
      setLines((prev) => [...prev.slice(-1500), item]);
    };

    pushLine('meta', `$ ${mode === 'shell' ? cmdInput : JSON.stringify(command)}`);

    try {
      await api.execStream(
        sandboxId,
        {
          command,
          workdir: workdir.trim() || '/workspace',
          timeout_ms: Number(timeoutMs) || 30_000,
          auto_wake: autoWake,
          ...(stdinText ? { stdin: stdinText } : {}),
          ...(envText.trim() ? { env: parseEnv() } : {}),
        },
        (ev: ExecStreamEvent) => {
          switch (ev.event) {
            case 'started':
              setActiveExecId(ev.exec_id);
              pushLine(
                'meta',
                `[started exec=${ev.exec_id} node=${ev.node_id} epoch=${ev.lease_epoch}]`,
              );
              break;
            case 'stdout':
              pushLine('stdout', ev.data);
              break;
            case 'stderr':
              pushLine('stderr', ev.data);
              break;
            case 'exit':
              runExit = {
                exec_id: ev.exec_id,
                exit_code: ev.exit_code,
                signal: ev.signal,
                timed_out: ev.timed_out,
                oom_killed: Boolean(ev.oom_killed || ev.resource_usage?.oom_killed),
                duration_ms: ev.duration_ms,
                sync_revision: ev.sync_revision,
                resource_usage: ev.resource_usage,
              };
              setLastExit(runExit);
              pushLine(
                'meta',
                `[exit code=${ev.exit_code ?? 'null'} signal=${ev.signal ?? 'none'} duration=${ev.duration_ms}ms]`,
              );
              break;
            case 'error':
              pushLine('error', `[error ${ev.code}] ${ev.message}`);
              break;
          }
        },
        ac.signal,
      );
      void onExecFinished();
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') {
        pushLine('meta', '[stream aborted by client]');
      } else {
        pushLine('error', `[request error] ${err instanceof Error ? err.message : String(err)}`);
        pushError('Exec failed', err);
      }
    } finally {
      setRuns((prev) =>
        [
          {
            id: runId,
            command: cmdInput,
            mode,
            startedAt,
            exit: runExit,
            output: runOutput.slice(-400),
          },
          ...prev,
        ].slice(0, 20),
      );
      setRunning(false);
      setActiveExecId(null);
      abortRef.current = null;
    }
  };

  const handleStop = async () => {
    const eid = activeExecId;
    if (eid) {
      try {
        await api.killExec(sandboxId, eid);
        setLines((prev) => [
          ...prev,
          { id: lineSeq++, stream: 'meta', text: `[sent SIGKILL to ${eid}]` },
        ]);
      } catch {
        // fallback to aborting stream
      }
    }
    abortRef.current?.abort();
  };

  const plainOutputText = () =>
    lines
      .map((l) => (l.stream === 'meta' || l.stream === 'error' ? `${l.text}\n` : stripAnsi(l.text)))
      .join('');

  const handleCopyOutput = () => {
    const text = plainOutputText();
    if (!text) return;
    void navigator.clipboard.writeText(text);
    setCopiedOut(true);
    window.setTimeout(() => setCopiedOut(false), 1500);
  };

  const handleDownloadOutput = () => {
    const text = plainOutputText();
    if (!text) return;
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rsandbox-${sandboxId}-exec-${Date.now()}.log`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-3">
      {/* Mode Switcher: NDJSON Command Stream vs Interactive Linux PTY */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          role="tablist"
          aria-label="Console mode"
          className="inline-flex rounded-lg border border-hairline bg-white dark:bg-[#12161f] p-0.5 text-xs"
        >
          <button
            type="button"
            role="tab"
            aria-selected={consoleType === 'stream'}
            onClick={() => setConsoleType('stream')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
              consoleType === 'stream'
                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Play className="h-3.5 w-3.5" />
            Command Stream (NDJSON)
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={consoleType === 'pty'}
            onClick={() => setConsoleType('pty')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
              consoleType === 'pty'
                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Terminal className="h-3.5 w-3.5" />
            Interactive Terminal (PTY)
          </button>
        </div>
      </div>

      {consoleType === 'pty' ? (
        <PtyTerminalPane sandboxId={sandboxId} onSessionClosed={onExecFinished} />
      ) : (
        <>
          {/* Command Input Form */}
          <form
            onSubmit={(e) => void handleRun(e)}
            className="surface-card rounded-xl p-3.5 space-y-3 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded-lg border border-hairline p-0.5 bg-slate-50 dark:bg-[#0b0d12]">
                <button
                  type="button"
                  onClick={() => setMode('shell')}
                  className={`rounded px-2.5 py-1 font-medium cursor-pointer ${
                    mode === 'shell'
                      ? 'bg-white dark:bg-[#181e2a] shadow-sm text-emerald-600 dark:text-emerald-300'
                      : 'text-slate-500'
                  }`}
                >
                  Shell (/bin/sh -c)
                </button>
                <button
                  type="button"
                  onClick={() => setMode('argv')}
                  className={`rounded px-2.5 py-1 font-medium cursor-pointer ${
                    mode === 'argv'
                      ? 'bg-white dark:bg-[#181e2a] shadow-sm text-emerald-600 dark:text-emerald-300'
                      : 'text-slate-500'
                  }`}
                >
                  Direct Argv
                </button>
              </div>

              <div className="flex items-center gap-3">
                <label className="flex items-center gap-1.5 cursor-pointer text-slate-500 dark:text-slate-400">
                  <input
                    type="checkbox"
                    checked={autoWake}
                    onChange={(e) => setAutoWake(e.target.checked)}
                  />
                  <span>Auto-wake</span>
                </label>
                <button
                  type="button"
                  onClick={() => setShowOptions((v) => !v)}
                  className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                >
                  {showOptions ? (
                    <ChevronDown className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5" />
                  )}
                  Options
                </button>
              </div>
            </div>

            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2">
              <div className="relative flex-1 min-w-[200px]">
                <Terminal className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-emerald-500" />
                <input
                  type="text"
                  aria-label="Command to execute inside sandbox"
                  value={cmdInput}
                  onChange={(e) => setCmdInput(e.target.value)}
                  placeholder={
                    mode === 'shell'
                      ? 'echo hello && ls -la /workspace'
                      : '["/bin/echo", "hello"] or /bin/echo hello'
                  }
                  className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] pl-9 pr-3 py-2 font-mono text-xs focus:border-emerald-500 focus:outline-none"
                />
              </div>

              {running ? (
                <button
                  type="button"
                  onClick={() => void handleStop()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-4 py-2 text-xs font-medium text-white hover:bg-rose-500 cursor-pointer shrink-0"
                >
                  <Square className="h-3.5 w-3.5" />
                  Kill
                </button>
              ) : (
                <button
                  type="submit"
                  disabled={!cmdInput.trim()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer shrink-0"
                >
                  <Play className="h-3.5 w-3.5" />
                  Run Stream
                </button>
              )}
            </div>

            {showOptions && (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 pt-2 border-t border-hairline">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Workdir</label>
                  <input
                    type="text"
                    value={workdir}
                    onChange={(e) => setWorkdir(e.target.value)}
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Timeout (ms)</label>
                  <input
                    type="number"
                    min={100}
                    value={timeoutMs}
                    onChange={(e) => setTimeoutMs(e.target.value)}
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">Stdin (optional)</label>
                  <input
                    type="text"
                    value={stdinText}
                    onChange={(e) => setStdinText(e.target.value)}
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                  />
                </div>
                <div className="sm:col-span-3">
                  <label className="block text-[11px] text-slate-500 mb-1">
                    Per-exec Env (KEY=VALUE per line)
                  </label>
                  <textarea
                    rows={2}
                    value={envText}
                    onChange={(e) => setEnvText(e.target.value)}
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2 font-mono text-xs"
                  />
                </div>
              </div>
            )}
          </form>

          {/* Output Terminal with ANSI color rendering + Copy / Download */}
          <div className="rounded-xl border border-[#1f2633] bg-[#090c12] text-[#e2e8f0] overflow-hidden shadow-lg">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1f2633] bg-[#0f131b] px-3.5 py-2 text-[11px] font-mono">
              <div className="flex items-center gap-2">
                <span
                  className={`h-2 w-2 rounded-full ${
                    running ? 'bg-amber-400 animate-pulse' : 'bg-emerald-500'
                  }`}
                />
                <span className="text-slate-400">
                  NDJSON Stream · ANSI ({running ? `running ${activeExecId ?? ''}` : 'idle'})
                </span>
              </div>
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  disabled={lines.length === 0}
                  onClick={handleCopyOutput}
                  className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 disabled:opacity-40 cursor-pointer"
                >
                  {copiedOut ? (
                    <Check className="h-3 w-3 text-emerald-400" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                  {copiedOut ? 'Copied' : 'Copy'}
                </button>
                <button
                  type="button"
                  disabled={lines.length === 0}
                  onClick={handleDownloadOutput}
                  className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 disabled:opacity-40 cursor-pointer"
                >
                  <Download className="h-3 w-3" />
                  Log
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setLines([]);
                    setLastExit(null);
                  }}
                  className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 cursor-pointer"
                >
                  <Trash2 className="h-3 w-3" />
                  Clear
                </button>
              </div>
            </div>

            <div className="h-[340px] overflow-y-auto p-3.5 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
              {lines.length === 0 ? (
                <div className="text-slate-500">
                  Ready. Streaming output from{' '}
                  <code>POST /v1/sandboxes/{sandboxId}/exec/stream</code> appears here with ANSI
                  color rendering.
                </div>
              ) : (
                lines.map((l) => (
                  <span
                    key={l.id}
                    className={
                      l.stream === 'stderr'
                        ? 'text-rose-400'
                        : l.stream === 'error'
                          ? 'block text-rose-300 font-semibold'
                          : l.stream === 'meta'
                            ? 'block text-slate-500 my-1'
                            : 'text-slate-100'
                    }
                  >
                    {l.stream === 'stdout' || l.stream === 'stderr' ? (
                      <AnsiText text={l.text} />
                    ) : (
                      l.text
                    )}
                  </span>
                ))
              )}
              <div ref={outEndRef} />
            </div>

            {/* Post-Exec Telemetry & cgroups v2 Usage Strip */}
            {lastExit && (
              <div className="border-t border-[#1f2633] bg-[#0f131b] px-3.5 py-2.5 flex flex-wrap items-center gap-2.5 text-[11px] font-mono">
                <span
                  className={`rounded px-2 py-0.5 font-semibold ${
                    lastExit.oom_killed || lastExit.timed_out || lastExit.exit_code !== 0
                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30'
                      : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'
                  }`}
                >
                  exit={lastExit.exit_code ?? 'null'}
                  {lastExit.signal ? ` sig=${lastExit.signal}` : ''}
                  {lastExit.timed_out ? ' TIMED_OUT' : ''}
                </span>

                {lastExit.oom_killed && (
                  <span className="inline-flex items-center gap-1 rounded bg-rose-600/30 border border-rose-500/50 px-2 py-0.5 text-rose-200 font-semibold">
                    <Flame className="h-3 w-3" /> OOM KILLED
                  </span>
                )}

                <span className="inline-flex items-center gap-1 text-slate-400">
                  <Clock className="h-3 w-3" /> {formatDurationMs(lastExit.duration_ms)}
                </span>

                {lastExit.resource_usage?.cgroup_enforced && (
                  <>
                    <span className="inline-flex items-center gap-1 text-emerald-400">
                      <Cpu className="h-3 w-3" />
                      CPU {formatMicros(lastExit.resource_usage.cpu_usage_us)}
                    </span>
                    {lastExit.resource_usage.memory_peak_bytes !== undefined && (
                      <span className="text-sky-300">
                        Peak RAM {formatBytes(lastExit.resource_usage.memory_peak_bytes)}
                      </span>
                    )}
                    {lastExit.resource_usage.pids_peak !== undefined && (
                      <span className="text-slate-300">
                        Peak PIDs {lastExit.resource_usage.pids_peak}
                      </span>
                    )}
                    {lastExit.resource_usage.cpu_throttled_us !== undefined &&
                      lastExit.resource_usage.cpu_throttled_us > 0 && (
                        <span className="text-amber-300">
                          Throttled {formatMicros(lastExit.resource_usage.cpu_throttled_us)}
                        </span>
                      )}
                  </>
                )}
              </div>
            )}
          </div>

          {/* Structured Session Execution History */}
          {runs.length > 0 && (
            <div className="surface-card rounded-xl overflow-hidden text-xs">
              <div className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] px-3.5 py-2 flex items-center justify-between">
                <span className="inline-flex items-center gap-1.5 font-semibold text-[11px] uppercase tracking-wider text-slate-500">
                  <History className="h-3.5 w-3.5 text-emerald-500" />
                  Session Execution History ({runs.length})
                </span>
                <button
                  type="button"
                  onClick={() => setRuns([])}
                  className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 cursor-pointer"
                >
                  Clear History
                </button>
              </div>
              <div className="divide-y divide-slate-200/60 dark:divide-slate-800/70 max-h-56 overflow-y-auto">
                {runs.map((r) => (
                  <div
                    key={r.id}
                    className="px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-slate-800/30"
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setLines(r.output);
                        setLastExit(r.exit);
                      }}
                      className="flex-1 min-w-[180px] text-left font-mono text-[11px] truncate hover:text-emerald-600 dark:hover:text-emerald-400 cursor-pointer"
                      title="Inspect output of this execution"
                    >
                      <span className="text-slate-400 mr-2">{r.startedAt}</span>
                      {r.command}
                    </button>
                    <div className="flex items-center gap-2 font-mono text-[10px] shrink-0">
                      {r.exit ? (
                        <>
                          <span
                            className={`rounded px-1.5 py-0.5 ${
                              r.exit.oom_killed || r.exit.timed_out || r.exit.exit_code !== 0
                                ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                                : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'
                            }`}
                          >
                            exit={r.exit.exit_code ?? 'null'}
                            {r.exit.oom_killed ? ' OOM' : ''}
                          </span>
                          <span className="text-slate-500">
                            {formatDurationMs(r.exit.duration_ms)}
                          </span>
                          {r.exit.resource_usage?.memory_peak_bytes !== undefined && (
                            <span className="text-sky-600 dark:text-sky-400">
                              {formatBytes(r.exit.resource_usage.memory_peak_bytes)}
                            </span>
                          )}
                        </>
                      ) : (
                        <span className="text-slate-400">aborted</span>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          setMode(r.mode);
                          setCmdInput(r.command);
                        }}
                        title="Load command into input"
                        className="rounded border border-hairline p-1 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        <RotateCcw className="h-3 w-3" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
