import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldOff,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../../api/client';
import type { SandboxInstance, SandboxNetEventRecord, SandboxProfile } from '../../api/types';
import { useToast } from '../../state/toast';
import { formatTimestamp } from '../../utils/format';

export function NetworkTab({ sandbox }: { sandbox: SandboxInstance }) {
  const { pushError } = useToast();

  const [profile, setProfile] = useState<SandboxProfile | null>(null);
  const [events, setEvents] = useState<SandboxNetEventRecord[]>([]);
  const [actionFilter, setActionFilter] = useState<'all' | 'allow' | 'block'>('all');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      try {
        const [evRes, profRes] = await Promise.all([
          api.listNetEvents(sandbox.id, { limit: 200, action: actionFilter }, signal),
          api.getProfile(sandbox.profile).catch(() => null),
        ]);
        if (signal?.aborted) return;
        setEvents(evRes.events ?? []);
        if (profRes) setProfile(profRes);
        setLoadError(null);
      } catch (err) {
        if (signal?.aborted || isAbortError(err)) return;
        setLoadError(describeError(err));
        pushError('Failed to load network events', err);
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [sandbox.id, sandbox.profile, actionFilter, pushError],
  );

  useEffect(() => {
    const ac = new AbortController();
    void load(ac.signal);
    return () => ac.abort();
  }, [load]);

  const policy = profile?.network_policy ?? 'isolated';

  return (
    <div className="space-y-4 text-xs">
      {/* Active Network Policy & Per-CLI NetGateway Rules Card */}
      <div className="surface-card rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold">
            <Shield className="h-4 w-4 text-emerald-500" />
            <span>Network Isolation &amp; Per-CLI NetGateway Policy</span>
          </div>
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <span
              className={`rounded-full border px-2.5 py-0.5 font-medium ${
                policy === 'isolated'
                  ? 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                  : policy === 'cli_bound'
                    ? 'border-sky-500/30 bg-sky-500/12 text-sky-700 dark:text-sky-300'
                    : 'border-amber-500/30 bg-amber-500/12 text-amber-700 dark:text-amber-300'
              }`}
            >
              policy={policy}
            </span>
            {profile && (
              <>
                <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5">
                  max_net={profile.max_net_mb} MiB/exec
                </span>
                <span
                  className={`rounded px-2 py-0.5 ${
                    profile.allow_private_net
                      ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                  }`}
                >
                  ssrf_guard={profile.allow_private_net ? 'off (private allowed)' : 'on'}
                </span>
              </>
            )}
          </div>
        </div>

        {profile && profile.bind_cli_net.length > 0 ? (
          <div className="space-y-1.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">
              Bound Per-CLI Egress Rules ({profile.bind_cli_net.length})
            </div>
            <div className="space-y-1">
              {profile.bind_cli_net.map((rule, idx) => (
                <div
                  key={idx}
                  className="surface-subtle rounded-lg px-2.5 py-1.5 font-mono text-[11px] break-all"
                >
                  {rule}
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="text-[11px] text-slate-500">
            {policy === 'isolated'
              ? 'Zero outbound network egress (isolated Linux CLONE_NEWNET loopback-only namespace).'
              : policy === 'host'
                ? 'Host network mode active (outbound traffic bypasses Per-CLI NetGateway).'
                : 'No Per-CLI egress bindings configured on this profile.'}
          </div>
        )}
      </div>

      {/* Event Log Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex rounded-lg border border-hairline bg-white dark:bg-[#12161f] p-0.5">
          {(['all', 'allow', 'block'] as const).map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => setActionFilter(mode)}
              className={`rounded-md px-3 py-1 font-medium cursor-pointer ${
                actionFilter === mode
                  ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {mode === 'all' ? 'All Events' : mode === 'allow' ? 'Allowed' : 'Blocked'}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-hairline px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Log
        </button>
      </div>

      {loadError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-rose-700 dark:text-rose-300 flex items-center gap-2"
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {/* Event Log Table */}
      <div className="surface-card rounded-xl overflow-hidden">
        {loading && events.length === 0 ? (
          <div className="p-8 text-center text-slate-500">Loading NetGateway events…</div>
        ) : events.length === 0 ? (
          <div className="p-10 text-center text-slate-500 space-y-2">
            {policy === 'isolated' ? (
              <ShieldOff className="mx-auto h-7 w-7 text-slate-400" />
            ) : (
              <Globe className="mx-auto h-7 w-7 text-slate-400" />
            )}
            <div className="font-medium text-slate-700 dark:text-slate-300">
              No Per-CLI NetGateway events recorded yet
            </div>
            <p className="text-[11px] max-w-md mx-auto">
              When commands execute under <code>cli_bound</code> policy, every allowed and blocked
              outbound DNS/HTTP/TLS/TCP connection is persisted in the host-protected event log and
              appears here.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-500">
                  <th className="py-2.5 pl-4 pr-3 font-medium">Timestamp</th>
                  <th className="py-2.5 pr-3 font-medium">Decision</th>
                  <th className="py-2.5 pr-3 font-medium">Caller CLI</th>
                  <th className="py-2.5 pr-3 font-medium">Target</th>
                  <th className="py-2.5 pr-4 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70 font-mono text-[11px]">
                {events.map((ev, idx) => (
                  <tr key={`${ev.timestamp}-${idx}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <td className="py-2 pl-4 pr-3 text-slate-500 whitespace-nowrap">
                      {formatTimestamp(ev.timestamp)}
                    </td>
                    <td className="py-2 pr-3">
                      {ev.allowed ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/12 px-2 py-0.5 text-[10px] font-medium text-emerald-700 dark:text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" /> ALLOW
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/12 px-2 py-0.5 text-[10px] font-medium text-rose-700 dark:text-rose-300">
                          <ShieldAlert className="h-3 w-3" /> BLOCK
                        </span>
                      )}
                    </td>
                    <td className="py-2 pr-3 text-slate-700 dark:text-slate-200">{ev.caller_cli}</td>
                    <td className="py-2 pr-3 text-sky-700 dark:text-sky-400 break-all">
                      {ev.target}
                    </td>
                    <td className="py-2 pr-4 text-slate-500 break-words">{ev.reason ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
