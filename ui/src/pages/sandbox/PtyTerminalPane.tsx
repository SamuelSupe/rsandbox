import { useCallback, useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { Plug, Power, RefreshCw, Terminal as TermIcon, Trash2 } from 'lucide-react';
import { api, describeError } from '../../api/client';
import { useToast } from '../../state/toast';

type ConnState = 'disconnected' | 'connecting' | 'connected' | 'error';

export function PtyTerminalPane({
  sandboxId,
  onSessionClosed,
}: {
  sandboxId: string;
  onSessionClosed?: () => Promise<void>;
}) {
  const { pushError } = useToast();

  const [shell, setShell] = useState('/bin/sh');
  const [workdir, setWorkdir] = useState('/workspace');
  const [connState, setConnState] = useState<ConnState>('disconnected');
  const [statusNote, setStatusNote] = useState<string>('Click Connect to attach an interactive Linux PTY');
  const [dims, setDims] = useState<{ cols: number; rows: number }>({ cols: 100, rows: 30 });

  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const ticketRequestRef = useRef<AbortController | null>(null);

  // Initialize xterm instance once
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const term = new XTerm({
      cursorBlink: true,
      fontSize: 12,
      lineHeight: 1.25,
      fontFamily:
        '"JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, Monaco, Consolas, monospace',
      theme: {
        background: '#090c12',
        foreground: '#e2e8f0',
        cursor: '#10b981',
        selectionBackground: 'rgba(16, 185, 129, 0.28)',
        black: '#1e293b',
        red: '#f87171',
        green: '#4ade80',
        yellow: '#facc15',
        blue: '#60a5fa',
        magenta: '#c084fc',
        cyan: '#22d3ee',
        white: '#e2e8f0',
        brightBlack: '#64748b',
        brightRed: '#fca5a5',
        brightGreen: '#86efac',
        brightYellow: '#fde047',
        brightBlue: '#93c5fd',
        brightMagenta: '#d8b4fe',
        brightCyan: '#67e8f9',
        brightWhite: '#ffffff',
      },
      scrollback: 3000,
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(el);
    try {
      fitAddon.fit();
      setDims({ cols: term.cols, rows: term.rows });
    } catch {
      // container may not have layout yet
    }

    const encoder = new TextEncoder();
    const dataDisp = term.onData((input) => {
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(encoder.encode(input));
      }
    });

    const resizeDisp = term.onResize(({ cols, rows }) => {
      setDims({ cols, rows });
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'resize', cols, rows }));
      }
    });

    const ro = new ResizeObserver(() => {
      try {
        fitAddon.fit();
      } catch {
        // ignore hidden container
      }
    });
    ro.observe(el);

    termRef.current = term;
    fitRef.current = fitAddon;

    term.writeln('\x1b[90m# rsandbox interactive PTY terminal (Linux namespaces + Seccomp + Landlock)\x1b[0m');
    term.writeln('\x1b[90m# Press "Connect PTY" above to attach a real shell session.\x1b[0m');

    return () => {
      ro.disconnect();
      dataDisp.dispose();
      resizeDisp.dispose();
      ticketRequestRef.current?.abort();
      ticketRequestRef.current = null;
      const ws = wsRef.current;
      wsRef.current = null;
      ws?.close(1000, 'unmount');
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [sandboxId]);

  const disconnect = useCallback(() => {
    const ws = wsRef.current;
    if (ws) {
      ws.close(1000, 'user_disconnect');
    }
    setConnState('disconnected');
    setStatusNote('Disconnected');
  }, []);

  const connect = useCallback(async () => {
    if (wsRef.current) {
      wsRef.current.close(1000, 'reconnect');
      wsRef.current = null;
    }
    const term = termRef.current;
    const fit = fitRef.current;
    if (!term) return;
    try {
      fit?.fit();
    } catch {
      // ignore
    }

    const cols = term.cols || 100;
    const rows = term.rows || 30;
    setDims({ cols, rows });
    setConnState('connecting');
    setStatusNote('Minting short-lived PTY ticket…');

    const ticketRequest = new AbortController();
    ticketRequestRef.current?.abort();
    ticketRequestRef.current = ticketRequest;
    try {
      const ticketRes = await api.issuePtyTicket(sandboxId, true, 30, ticketRequest.signal);
      if (ticketRequest.signal.aborted) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const baseWs = ticketRes.direct_ws_url
        ? ticketRes.direct_ws_url
        : `${proto}//${window.location.host}${ticketRes.ws_path}`;
      const qs = new URLSearchParams({
        ticket: ticketRes.ticket,
        cols: String(cols),
        rows: String(rows),
        shell: shell.trim() || '/bin/sh',
        workdir: workdir.trim() || '/workspace',
      });
      const wsUrl = `${baseWs}?${qs.toString()}`;

      setStatusNote(`Connecting to ${ticketRes.node_id} (epoch #${ticketRes.lease_epoch})…`);
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        setConnState('connected');
        setStatusNote(`Attached · ${ticketRes.node_id} · epoch #${ticketRes.lease_epoch}`);
        term.writeln(
          `\r\n\x1b[32m[connected to ${sandboxId} on ${ticketRes.node_id} (${cols}x${rows})]\x1b[0m\r\n`,
        );
        term.focus();
      };

      ws.onmessage = (ev) => {
        if (wsRef.current !== ws) return;
        if (ev.data instanceof ArrayBuffer) {
          term.write(new Uint8Array(ev.data));
        } else if (typeof ev.data === 'string') {
          term.write(ev.data);
        }
      };

      ws.onerror = () => {
        if (wsRef.current !== ws) return;
        setConnState('error');
        setStatusNote('WebSocket error');
      };

      ws.onclose = (ev) => {
        if (wsRef.current !== ws) return;
        wsRef.current = null;
        setConnState('disconnected');
        const reason = ev.reason ? ` (${ev.reason})` : '';
        setStatusNote(`Session closed${reason}`);
        term.writeln(`\r\n\x1b[90m[PTY session closed${reason}]\x1b[0m`);
        if (onSessionClosed) {
          void onSessionClosed();
        }
      };
    } catch (err) {
      if (ticketRequest.signal.aborted) return;
      const msg = describeError(err);
      setConnState('error');
      setStatusNote(msg);
      term.writeln(`\r\n\x1b[31m[PTY error] ${msg}\x1b[0m`);
      pushError('Failed to attach PTY terminal', err);
    } finally {
      if (ticketRequestRef.current === ticketRequest) ticketRequestRef.current = null;
    }
  }, [sandboxId, shell, workdir, onSessionClosed, pushError]);

  return (
    <div className="space-y-3 text-xs">
      {/* Control Toolbar */}
      <div className="surface-card rounded-xl p-3 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-1.5">
            <span className="text-[11px] text-slate-500">Shell</span>
            <select
              value={['/bin/sh', '/bin/bash', '/bin/ash'].includes(shell) ? shell : 'custom'}
              onChange={(e) => {
                if (e.target.value !== 'custom') setShell(e.target.value);
              }}
              disabled={connState === 'connected' || connState === 'connecting'}
              className="rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2 py-1 font-mono text-xs disabled:opacity-50"
            >
              <option value="/bin/sh">/bin/sh</option>
              <option value="/bin/bash">/bin/bash</option>
              <option value="/bin/ash">/bin/ash</option>
            </select>
          </div>
          <div className="inline-flex items-center gap-1.5">
            <span className="text-[11px] text-slate-500">Workdir</span>
            <input
              value={workdir}
              onChange={(e) => setWorkdir(e.target.value)}
              disabled={connState === 'connected' || connState === 'connecting'}
              className="w-36 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2 py-1 font-mono text-xs disabled:opacity-50"
            />
          </div>
        </div>

        <div className="flex items-center gap-2">
          {connState === 'connected' ? (
            <button
              type="button"
              onClick={disconnect}
              className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 font-medium text-white hover:bg-rose-500 cursor-pointer"
            >
              <Power className="h-3.5 w-3.5" /> Disconnect
            </button>
          ) : (
            <button
              type="button"
              disabled={connState === 'connecting'}
              onClick={() => void connect()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
            >
              {connState === 'connecting' ? (
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Plug className="h-3.5 w-3.5" />
              )}
              {connState === 'connecting' ? 'Connecting…' : 'Connect PTY'}
            </button>
          )}
        </div>
      </div>

      {/* Terminal Frame */}
      <div className="rounded-xl border border-[#1f2633] bg-[#090c12] overflow-hidden shadow-lg">
        <div className="flex items-center justify-between gap-2 border-b border-[#1f2633] bg-[#0f131b] px-3.5 py-2 text-[11px] font-mono text-slate-400">
          <div className="flex items-center gap-2 min-w-0">
            <span
              className={`h-2 w-2 rounded-full shrink-0 ${
                connState === 'connected'
                  ? 'bg-emerald-500'
                  : connState === 'connecting'
                    ? 'bg-amber-400 animate-pulse'
                    : connState === 'error'
                      ? 'bg-rose-500'
                      : 'bg-slate-500'
              }`}
            />
            <TermIcon className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
            <span className="truncate">{statusNote}</span>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <span>
              {dims.cols}×{dims.rows}
            </span>
            <button
              type="button"
              onClick={() => termRef.current?.clear()}
              className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 cursor-pointer"
            >
              <Trash2 className="h-3 w-3" /> Clear
            </button>
          </div>
        </div>
        <div
          ref={containerRef}
          className="h-[420px] w-full p-2"
          aria-label="Interactive PTY terminal"
        />
      </div>
    </div>
  );
}
