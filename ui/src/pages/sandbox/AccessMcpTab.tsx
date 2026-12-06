import { useEffect, useState } from 'react';
import { Clock, Eye, EyeOff, Plug, Ticket } from 'lucide-react';
import { api } from '../../api/client';
import type { LeaseTicketResponse, SandboxInstance } from '../../api/types';
import { useToast } from '../../state/toast';
import { CopyButton } from '../../components/CopyButton';
import { McpPlayground } from '../../components/McpPlayground';

export function AccessMcpTab({ sandbox }: { sandbox: SandboxInstance }) {
  const { pushError, pushSuccess } = useToast();
  const [ttlSecs, setTtlSecs] = useState(60);
  const [issuing, setIssuing] = useState(false);
  const [ticket, setTicket] = useState<LeaseTicketResponse | null>(null);
  const [showTicket, setShowTicket] = useState(false);
  const [remainingSec, setRemainingSec] = useState<number>(0);

  useEffect(() => {
    if (!ticket) return;
    const update = () => {
      const diff = Math.max(0, Math.round((Date.parse(ticket.expires_at) - Date.now()) / 1000));
      setRemainingSec(diff);
    };
    update();
    const id = window.setInterval(update, 1000);
    return () => window.clearInterval(id);
  }, [ticket]);

  const issueTicket = async () => {
    setIssuing(true);
    try {
      const res = await api.issueLeaseTicket(sandbox.id, ttlSecs);
      setTicket(res);
      setShowTicket(false);
      pushSuccess('Lease ticket issued', `Valid for ${ttlSecs}s on ${res.node_id}`);
    } catch (err) {
      pushError('Failed to issue lease ticket', err);
    } finally {
      setIssuing(false);
    }
  };

  const origin = window.location.origin;
  const pinnedMcpUrl = `${origin}/mcp/sandboxes/${encodeURIComponent(sandbox.id)}`;
  const stdioConfig = JSON.stringify(
    {
      mcpServers: {
        [`rsandbox-${sandbox.name ?? sandbox.id}`]: {
          command: 'rsandboxd',
          args: ['mcp-stdio', '--url', origin, '--sandbox', sandbox.id],
          env: { RSANDBOXD_MCP_TOKEN: '<your-mcp-token>' },
        },
      },
    },
    null,
    2,
  );

  const directCurl = ticket
    ? `curl -sS -X POST "${ticket.worker_direct_url}/worker/v1/sandboxes/${sandbox.id}/exec" \\\n  -H "X-Lease-Ticket: ${ticket.ticket}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"command":["/bin/sh","-c","uname -a"]}'`
    : '';

  return (
    <div className="space-y-4 text-xs">
      {/* Pinned MCP Config */}
      <div className="surface-card rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold">
            <Plug className="h-4 w-4 text-emerald-500 shrink-0" />
            Pinned MCP Streamable HTTP &amp; stdio Bridge
          </div>
          <CopyButton value={stdioConfig} label="Copy JSON" />
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <span className="text-slate-600 dark:text-slate-400">Pinned Endpoint:</span>
          <code className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5 text-emerald-700 dark:text-emerald-400 break-all">
            {pinnedMcpUrl}
          </code>
          <CopyButton value={pinnedMcpUrl} />
        </div>
        <pre className="rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-3 font-mono text-[11px] overflow-x-auto">
          {stdioConfig}
        </pre>
      </div>

      {/* Pinned MCP Tool Playground */}
      <div className="surface-card rounded-xl p-4">
        <McpPlayground endpoint={`/mcp/sandboxes/${encodeURIComponent(sandbox.id)}`} />
      </div>

      {/* Direct 1-Hop Lease Ticket Generator */}
      <div className="surface-card rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2 font-semibold">
              <Ticket className="h-4 w-4 text-cyan-500 shrink-0" />
              1-Hop Direct Worker Lease Ticket
            </div>
            <p className="mt-0.5 text-slate-600 dark:text-slate-400">
              Issues a short-lived HMAC-signed <code>X-Lease-Ticket</code> bound to this
              sandbox&apos;s active node and fencing <code>lease_epoch</code> for low-latency direct
              data-plane calls.
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <select
              aria-label="Lease ticket TTL"
              value={ttlSecs}
              onChange={(e) => setTtlSecs(Number(e.target.value))}
              className="rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs"
            >
              <option value={30}>30s TTL</option>
              <option value={60}>60s TTL</option>
              <option value={180}>180s TTL</option>
              <option value={300}>300s TTL</option>
            </select>
            <button
              type="button"
              disabled={issuing}
              onClick={() => void issueTicket()}
              className="rounded-lg bg-emerald-600 px-3.5 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
            >
              {issuing ? 'Issuing…' : 'Issue Lease Ticket'}
            </button>
          </div>
        </div>

        {ticket && (
          <div className="surface-subtle rounded-lg p-3.5 space-y-2.5 font-mono text-[11px]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-3">
                <span>
                  <span className="text-slate-500">node:</span> {ticket.node_id}
                </span>
                <span>
                  <span className="text-slate-500">epoch:</span> #{ticket.lease_epoch}
                </span>
                <span className="break-all">
                  <span className="text-slate-500">direct_url:</span> {ticket.worker_direct_url}
                </span>
              </div>
              <span
                className={`inline-flex items-center gap-1 rounded px-2 py-0.5 ${
                  remainingSec > 0
                    ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                    : 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                }`}
              >
                <Clock className="h-3 w-3" />
                {remainingSec > 0 ? `expires in ${remainingSec}s` : 'EXPIRED'}
              </span>
            </div>

            <div className="flex items-center justify-between gap-2 rounded border border-hairline bg-white dark:bg-[#0b0d12] px-2.5 py-1.5">
              <span className="truncate">
                {showTicket ? ticket.ticket : '••••••••••••••••••••••••••••••••••••••••'}
              </span>
              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  onClick={() => setShowTicket((v) => !v)}
                  className="p-1 text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                  aria-label={showTicket ? 'Hide lease ticket' : 'Show lease ticket'}
                >
                  {showTicket ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
                <CopyButton value={ticket.ticket} label="Ticket" />
                <CopyButton value={directCurl} label="cURL" />
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
