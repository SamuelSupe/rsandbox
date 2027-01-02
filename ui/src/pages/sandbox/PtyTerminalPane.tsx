import { useCallback, useEffect, useRef, useState } from 'react';
import { Terminal as XTerm } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import { Plug, Power, RefreshCw, Terminal as TermIcon, Trash2 } from 'lucide-react';
import { api, describeError } from '../../api/client';
import { useToast } from '../../state/toast';
import { Btn, Card, Input, Select } from '../../components/ui';
import { buildPtyAuthFrame, buildPtyWsUrl } from '../../utils/uiHelpers';

type ConnState = 'disconnected' | 'connecting' | 'connected' | 'error';
const PRESET_SHELLS = ['/bin/sh', '/bin/bash', '/bin/ash'] as const;

const XTERM_THEME = {
  background: '#090c12', foreground: '#e2e8f0', cursor: '#10b981', selectionBackground: 'rgba(16, 185, 129, 0.28)',
  black: '#1e293b', red: '#f87171', green: '#4ade80', yellow: '#facc15', blue: '#60a5fa', magenta: '#c084fc', cyan: '#22d3ee', white: '#e2e8f0',
  brightBlack: '#64748b', brightRed: '#fca5a5', brightGreen: '#86efac', brightYellow: '#fde047', brightBlue: '#93c5fd', brightMagenta: '#d8b4fe', brightCyan: '#67e8f9', brightWhite: '#ffffff',
};

export function PtyTerminalPane({ sandboxId, onSessionClosed }: { sandboxId: string; onSessionClosed?: () => Promise<void> }) {
  const { pushError } = useToast();
  const [shell, setShell] = useState('/bin/sh');
  const [customShellMode, setCustomShellMode] = useState(false);
  const [workdir, setWorkdir] = useState('/workspace');
  const [connState, setConnState] = useState<ConnState>('disconnected');
  const [statusNote, setStatusNote] = useState('Click Connect to attach an interactive Linux PTY');
  const [dims, setDims] = useState({ cols: 100, rows: 30 });

  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const authedRef = useRef(false);
  const ticketReqRef = useRef<AbortController | null>(null);
  const intentionalCloseRef = useRef(false);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const term = new XTerm({
      cursorBlink: true, fontSize: 12, lineHeight: 1.25, scrollback: 3000, theme: XTERM_THEME,
      fontFamily: '"JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, Monaco, Consolas, monospace',
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    try { fit.fit(); setDims({ cols: term.cols, rows: term.rows }); } catch { /* hidden */ }

    const encoder = new TextEncoder();
    const d1 = term.onData((input) => { if (authedRef.current && wsRef.current?.readyState === WebSocket.OPEN) wsRef.current.send(encoder.encode(input)); });
    const d2 = term.onResize(({ cols, rows }) => {
      setDims({ cols, rows });
      if (authedRef.current && wsRef.current?.readyState === WebSocket.OPEN) wsRef.current.send(JSON.stringify({ type: 'resize', cols, rows }));
    });
    const ro = new ResizeObserver(() => { try { fit.fit(); } catch { /* ignore */ } });
    ro.observe(el);

    termRef.current = term; fitRef.current = fit;
    term.writeln('\x1b[90m# rsandbox interactive PTY terminal (Linux namespaces + Seccomp + Landlock)\x1b[0m');
    term.writeln('\x1b[90m# Press "Connect PTY" above to attach a real shell session.\x1b[0m');

    return () => {
      ro.disconnect(); d1.dispose(); d2.dispose();
      ticketReqRef.current?.abort(); ticketReqRef.current = null;
      authedRef.current = false;
      const ws = wsRef.current; wsRef.current = null; ws?.close(1000, 'unmount');
      term.dispose(); termRef.current = null; fitRef.current = null;
    };
  }, [sandboxId]);

  const disconnect = useCallback(() => {
    intentionalCloseRef.current = true;
    authedRef.current = false;
    wsRef.current?.close(1000, 'user_disconnect');
    setConnState('disconnected'); setStatusNote('Disconnected');
  }, []);

  const connect = useCallback(async () => {
    if (wsRef.current) {
      intentionalCloseRef.current = true;
      authedRef.current = false;
      wsRef.current.close(1000, 'reconnect');
      wsRef.current = null;
    }
    const term = termRef.current;
    if (!term) return;
    try { fitRef.current?.fit(); } catch { /* ignore */ }

    const cols = term.cols || 100, rows = term.rows || 30;
    setDims({ cols, rows }); setConnState('connecting'); setStatusNote('Minting short-lived PTY ticket…');
    ticketReqRef.current?.abort();
    const ac = (ticketReqRef.current = new AbortController());
    try {
      const res = await api.issuePtyTicket(sandboxId, true, 30, ac.signal);
      if (ac.signal.aborted) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const baseWs = res.direct_ws_url || `${proto}//${window.location.host}${res.ws_path}`;
      const wsUrl = buildPtyWsUrl(baseWs, { cols, rows, shell, workdir });
      setStatusNote(`Connecting to ${res.node_id} (epoch #${res.lease_epoch})…`);
      intentionalCloseRef.current = false;
      authedRef.current = false;
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;

      let opened = false;
      let hadError = false;

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        ws.send(buildPtyAuthFrame(res.ticket));
        authedRef.current = true;
        opened = true;
        setConnState('connected'); setStatusNote(`Attached · ${res.node_id} · epoch #${res.lease_epoch}`);
        term.writeln(`\r\n\x1b[32m[connected to ${sandboxId} on ${res.node_id} (${cols}x${rows})]\x1b[0m\r\n`);
        term.focus();
      };
      ws.onmessage = (ev) => {
        if (wsRef.current !== ws) return;
        if (ev.data instanceof ArrayBuffer) term.write(new Uint8Array(ev.data));
        else if (typeof ev.data === 'string') term.write(ev.data);
      };
      ws.onerror = () => {
        if (wsRef.current === ws) {
          hadError = true;
          setConnState('error');
          setStatusNote('WebSocket error');
        }
      };
      ws.onclose = (ev) => {
        if (wsRef.current !== ws) return;
        authedRef.current = false;
        wsRef.current = null;
        const intentional = intentionalCloseRef.current;
        intentionalCloseRef.current = false;
        const abnormal = !intentional && (hadError || !opened || !ev.wasClean || (ev.code !== 1000 && ev.code !== 1001));
        const reason = ev.reason ? ` (${ev.reason})` : '';
        const codeTag = ev.code ? ` code=${ev.code}` : '';
        if (abnormal) {
          const msg = !opened
            ? `PTY connection failed${codeTag}${reason}`
            : `PTY connection closed abnormally${codeTag}${reason}`;
          setConnState('error');
          setStatusNote(msg);
          term.writeln(`\r\n\x1b[31m[${msg}]\x1b[0m`);
        } else {
          setConnState('disconnected');
          setStatusNote(`Session closed${reason}`);
          term.writeln(`\r\n\x1b[90m[PTY session closed${reason}]\x1b[0m`);
        }
        if (onSessionClosed) void onSessionClosed();
      };
    } catch (err) {
      if (ac.signal.aborted) return;
      const msg = describeError(err);
      setConnState('error'); setStatusNote(msg);
      term.writeln(`\r\n\x1b[31m[PTY error] ${msg}\x1b[0m`);
      pushError('Failed to attach PTY terminal', err);
    } finally { if (ticketReqRef.current === ac) ticketReqRef.current = null; }
  }, [sandboxId, shell, workdir, onSessionClosed, pushError]);

  const locked = connState === 'connected' || connState === 'connecting';
  const dotCls = connState === 'connected' ? 'bg-emerald-500' : connState === 'connecting' ? 'bg-amber-400 animate-pulse' : connState === 'error' ? 'bg-rose-500' : 'bg-slate-500';

  return (
    <div className="space-y-3 text-xs">
      <Card className="p-3 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex items-center gap-1.5">
            <span className="text-[11px] text-slate-500">Shell</span>
            <Select
              mono
              disabled={locked}
              value={customShellMode || !PRESET_SHELLS.includes(shell as (typeof PRESET_SHELLS)[number]) ? 'custom' : shell}
              onChange={(e) => {
                if (e.target.value === 'custom') {
                  setCustomShellMode(true);
                } else {
                  setCustomShellMode(false);
                  setShell(e.target.value);
                }
              }}
              className="!w-auto !py-1 !px-2"
            >
              {PRESET_SHELLS.map((sh) => <option key={sh} value={sh}>{sh}</option>)}
              <option value="custom">Custom…</option>
            </Select>
            {(customShellMode || !PRESET_SHELLS.includes(shell as (typeof PRESET_SHELLS)[number])) && (
              <Input
                mono
                disabled={locked}
                aria-label="Custom PTY shell path"
                value={shell}
                onChange={(e) => setShell(e.target.value)}
                placeholder="/usr/bin/zsh"
                className="!w-32 !py-1 !px-2"
              />
            )}
          </div>
          <div className="inline-flex items-center gap-1.5">
            <span className="text-[11px] text-slate-500">Workdir</span>
            <Input mono disabled={locked} value={workdir} onChange={(e) => setWorkdir(e.target.value)} className="!w-36 !py-1 !px-2" />
          </div>
        </div>
        {connState === 'connected'
          ? <Btn variant="danger" onClick={disconnect}><Power className="h-3.5 w-3.5" /> Disconnect</Btn>
          : <Btn variant="primary" disabled={connState === 'connecting'} onClick={() => void connect()}>
              {connState === 'connecting' ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Plug className="h-3.5 w-3.5" />}
              {connState === 'connecting' ? 'Connecting…' : 'Connect PTY'}
            </Btn>}
      </Card>

      <div className="rounded-xl border border-[#1f2633] bg-[#090c12] overflow-hidden shadow-lg">
        <div className="flex items-center justify-between gap-2 border-b border-[#1f2633] bg-[#0f131b] px-3.5 py-2 text-[11px] font-mono text-slate-400">
          <div className="flex items-center gap-2 min-w-0">
            <span className={`h-2 w-2 rounded-full shrink-0 ${dotCls}`} />
            <TermIcon className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
            <span className="truncate">{statusNote}</span>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <span>{dims.cols}×{dims.rows}</span>
            <button type="button" onClick={() => termRef.current?.clear()} className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-100 cursor-pointer"><Trash2 className="h-3 w-3" /> Clear</button>
          </div>
        </div>
        <div ref={containerRef} className="h-[420px] w-full p-2" aria-label="Interactive PTY terminal" />
      </div>
    </div>
  );
}
