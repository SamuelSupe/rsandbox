import { useState } from 'react';
import { CheckCircle2, Globe, RefreshCw, Shield, ShieldAlert, ShieldOff } from 'lucide-react';
import { api } from '../../api/client';
import type { SandboxInstance, SandboxNetEventRecord, SandboxProfile } from '../../api/types';
import { usePolledData } from '../../hooks/usePolled';
import { useAuth } from '../../state/auth';
import { Badge, Btn, Card, EmptyState, ErrorBanner, ModeToggle, PageHeader } from '../../components/ui';
import { formatTimestamp } from '../../utils/format';

export function NetworkTab({ sandbox }: { sandbox: SandboxInstance }) {
  const { isAdmin } = useAuth();
  const [actionFilter, setActionFilter] = useState<'all' | 'allow' | 'block'>('all');
  const { data, loading, error: loadError, reload } = usePolledData(
    async (sig) => {
      const [evRes, profile] = await Promise.all([
        api.listNetEvents(sandbox.id, { limit: 200, action: actionFilter, auto_wake: isAdmin }, sig),
        api.getProfile(sandbox.profile).catch(() => null),
      ]);
      return { events: evRes.events ?? [], profile };
    },
    { initial: { events: [] as SandboxNetEventRecord[], profile: null as SandboxProfile | null }, deps: [sandbox.id, sandbox.profile, actionFilter, isAdmin], poll: false, trackUpdated: false, reportReachability: false, errorTitle: 'Failed to load network events' },
  );

  const { events, profile } = data;
  const policy = profile?.network_policy ?? 'isolated';

  return (
    <div className="space-y-4 text-xs">
      <Card className="p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold"><Shield className="h-4 w-4 text-emerald-500" /> Network Isolation &amp; Per-CLI NetGateway Policy</div>
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <Badge pill mono tone={policy === 'isolated' ? 'emerald' : policy === 'cli_bound' ? 'sky' : 'amber'}>policy={policy}</Badge>
            {profile && (
              <>
                <span className="rounded bg-slate-100 dark:bg-slate-800 px-2 py-0.5">max_net={profile.max_net_mb} MiB/exec</span>
                <Badge mono tone={profile.allow_private_net ? 'amber' : 'slate'}>ssrf_guard={profile.allow_private_net ? 'off (private allowed)' : 'on'}</Badge>
              </>
            )}
          </div>
        </div>
        {profile && profile.bind_cli_net.length > 0 ? (
          <div className="space-y-1.5">
            <div className="text-[11px] uppercase tracking-wider text-slate-500">Bound Per-CLI Egress Rules ({profile.bind_cli_net.length})</div>
            <div className="space-y-1">
              {profile.bind_cli_net.map((rule, i) => <div key={i} className="surface-subtle rounded-lg px-2.5 py-1.5 font-mono text-[11px] break-all">{rule}</div>)}
            </div>
          </div>
        ) : (
          <div className="text-[11px] text-slate-500">
            {policy === 'isolated' ? 'Zero outbound network egress (isolated Linux CLONE_NEWNET loopback-only namespace).'
              : policy === 'host' ? 'Host network mode active (outbound traffic bypasses Per-CLI NetGateway).'
              : 'No Per-CLI egress bindings configured on this profile.'}
          </div>
        )}
      </Card>

      <PageHeader
        left={<ModeToggle value={actionFilter} onChange={setActionFilter} options={[{ value: 'all', label: 'All Events' }, { value: 'allow', label: 'Allowed' }, { value: 'block', label: 'Blocked' }]} />}
        right={<Btn onClick={reload}><RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh Log</Btn>}
      />

      {loadError && <ErrorBanner message={loadError} />}

      <Card className="overflow-hidden">
        {loading && events.length === 0 ? (
          <EmptyState description="Loading NetGateway events…" />
        ) : events.length === 0 ? (
          <EmptyState
            className="p-10" icon={policy === 'isolated' ? <ShieldOff className="h-7 w-7" /> : <Globe className="h-7 w-7" />}
            title="No Per-CLI NetGateway events recorded yet"
            description={<>When commands execute under <code>cli_bound</code> policy, every allowed and blocked outbound DNS/HTTP/TLS/TCP connection is persisted in the host-protected event log and appears here.</>}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-500">
                  <th className="py-2.5 pl-4 pr-3 font-medium">Timestamp</th><th className="py-2.5 pr-3 font-medium">Decision</th>
                  <th className="py-2.5 pr-3 font-medium">Caller CLI</th><th className="py-2.5 pr-3 font-medium">Target</th>
                  <th className="py-2.5 pr-4 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70 font-mono text-[11px]">
                {events.map((ev, i) => (
                  <tr key={`${ev.timestamp}-${i}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <td className="py-2 pl-4 pr-3 text-slate-500 whitespace-nowrap">{formatTimestamp(ev.timestamp)}</td>
                    <td className="py-2 pr-3">
                      <Badge pill tone={ev.allowed ? 'emerald' : 'rose'} className="!text-[10px]">
                        {ev.allowed ? <><CheckCircle2 className="h-3 w-3" /> ALLOW</> : <><ShieldAlert className="h-3 w-3" /> BLOCK</>}
                      </Badge>
                    </td>
                    <td className="py-2 pr-3 text-slate-700 dark:text-slate-200">{ev.caller_cli}</td>
                    <td className="py-2 pr-3 text-sky-700 dark:text-sky-400 break-all">{ev.target}</td>
                    <td className="py-2 pr-4 text-slate-500 break-words">{ev.reason ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
