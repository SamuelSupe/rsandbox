import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity, AlertTriangle, ArrowRight, Box, Cpu, Crown, ExternalLink, Flame, HardDrive,
  Layers, RefreshCw, Server, ShieldAlert, Sparkles, Zap,
} from 'lucide-react';
import { api } from '../api/client';
import { getHistogramStats, parsePrometheusText, sumMetric, sumMetricExcluding, type HistogramStats, type PromMetricFamily } from '../api/prometheus';
import type { AuditEventView, MetricsSnapshot } from '../api/types';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { useObservability } from '../state/observability';
import { usePolling } from '../state/polling';
import { usePolledData } from '../hooks/usePolled';
import { Sparkline } from '../components/Sparkline';
import { Badge, Btn, Card, ErrorBanner, ProgressBar } from '../components/ui';
import { formatDurationMs, formatRelativeTime } from '../utils/format';

const UI_AND_PROBE_ROUTES = new Set([
  '/', '/ui', '/ui/', '/ui/{*path}', '/v1/ui/bootstrap', '/v1/auth/me', '/v1/readyz', '/v1/healthz', '/v1/metrics', '/metrics', '/v1/audit',
]);

function renderLatency(s: HistogramStats): { value: string; sub: string } {
  if (s.count === 0) return { value: '—', sub: 'No samples yet' };
  if (s.count < 5) return { value: `${formatDurationMs(s.avgMs)} avg`, sub: `Exact mean (n=${s.count})` };
  return { value: `${formatDurationMs(s.p50Ms)} / ${formatDurationMs(s.p95Ms)}`, sub: `p50 / p95 · avg ${formatDurationMs(s.avgMs)} (n=${s.count})` };
}

export function OverviewPage() {
  const { bootstrap, isAdmin } = useAuth();
  const { t } = useI18n();
  const { safeGrafanaUrl } = useObservability();
  const { lastUpdated, readiness, connectionState, triggerRefresh } = usePolling();
  const [history, setHistory] = useState<{ running: number; apiReqsDelta: number }[]>([]);
  const prevApiRef = useRef<number | null>(null);

  const { data, loading, error: loadError } = usePolledData(
    async (signal) => {
      const [mRes, aRes, pRes] = await Promise.allSettled([
        api.metrics(undefined, signal),
        api.listAudit({ limit: 12 }, signal),
        bootstrap?.metrics_enabled ? api.prometheusText(signal) : Promise.resolve(''),
      ]);
      if (mRes.status === 'rejected') throw mRes.reason;
      const promOk = pRes.status === 'fulfilled' && Boolean(pRes.value);
      const prom = promOk && pRes.status === 'fulfilled' ? parsePrometheusText(pRes.value) : [];
      const audit = aRes.status === 'fulfilled' ? aRes.value.events : [];
      let delta = 0;
      if (promOk) {
        const apiTotal = sumMetricExcluding(prom, 'rsandboxd_http_requests_total', 'route', UI_AND_PROBE_ROUTES);
        delta = prevApiRef.current === null ? 0 : Math.max(0, apiTotal - prevApiRef.current);
        prevApiRef.current = apiTotal;
      }
      setHistory((prev) => [...prev.slice(-59), { running: mRes.value.sandboxes_running, apiReqsDelta: delta }]);
      return { metrics: mRes.value, prom, audit };
    },
    {
      initial: { metrics: null as MetricsSnapshot | null, prom: [] as PromMetricFamily[], audit: [] as AuditEventView[] },
      deps: [bootstrap?.metrics_enabled],
      errorTitle: 'Failed to load cluster metrics',
      dedupeKey: 'overview-metrics-error',
      notifyOnce: true,
    },
  );

  const { metrics, prom, audit } = data;
  const execDisp = renderLatency(getHistogramStats(prom, 'rsandboxd_exec_duration_seconds'));
  const wakeDisp = renderLatency(getHistogramStats(prom, 'rsandboxd_wake_duration_seconds'));
  const oomKills = sumMetric(prom, 'rsandboxd_exec_oom_kills_total');
  const pidsRej = sumMetric(prom, 'rsandboxd_exec_pids_rejected_total');
  const ociPulls = sumMetric(prom, 'rsandbox_oci_image_pulls_total');
  const netBlocked = sumMetric(prom, 'rsandbox_net_gateway_events_total', { action: 'block' });
  const pgInUse = sumMetric(prom, 'rsandboxd_pg_pool_connections', { state: 'in_use' });
  const pgMax = sumMetric(prom, 'rsandboxd_pg_pool_connections', { state: 'max' });
  const apiWorkloadReqs = sumMetricExcluding(prom, 'rsandboxd_http_requests_total', 'route', UI_AND_PROBE_ROUTES);

  const isHa = (metrics?.ha_mode ?? readiness?.ha_mode ?? bootstrap?.ha_mode) === 'postgres_active_active';
  const capPct = metrics?.max_running_sandboxes && metrics.max_running_sandboxes > 0
    ? Math.min(100, Math.round((metrics.sandboxes_running / metrics.max_running_sandboxes) * 100))
    : null;
  const isOffline = connectionState === 'offline' || !!loadError;
  const healthBadge: { label: string; tone: 'rose' | 'amber' | 'slate' | 'emerald' } = isOffline
    ? { label: 'Unreachable', tone: 'rose' }
    : connectionState === 'degraded' || readiness?.ok === false
      ? { label: 'Degraded', tone: 'amber' }
      : loading && !metrics ? { label: 'Connecting…', tone: 'slate' } : { label: 'Healthy', tone: 'emerald' };

  const teleTiles = [
    { icon: <Cpu className="h-3.5 w-3.5 text-emerald-500 shrink-0" />, label: 'Exec Latency', val: execDisp.value, sub: execDisp.sub, title: execDisp.value },
    { icon: <Zap className="h-3.5 w-3.5 text-cyan-500 shrink-0" />, label: 'Wake Latency', val: wakeDisp.value, sub: wakeDisp.sub, title: wakeDisp.value },
    {
      icon: <Flame className="h-3.5 w-3.5 text-rose-500 shrink-0" />, label: 'OOM / PIDs Cap', sub: 'cgroups v2 events',
      val: <><span className={oomKills > 0 ? 'text-rose-500' : ''}>{oomKills}</span><span className="text-slate-400"> / </span><span className={pidsRej > 0 ? 'text-amber-500' : ''}>{pidsRej}</span></>,
    },
    {
      icon: <ShieldAlert className="h-3.5 w-3.5 text-amber-500 shrink-0" />, label: 'NetGW / OCI', sub: 'blocked / pulls',
      val: <>{netBlocked} <span className="text-slate-400">/</span> {ociPulls}</>,
    },
  ];

  return (
    <div className="space-y-5">
      {loadError && metrics && (
        <ErrorBanner
          tone="amber"
          title={`Showing stale cluster metrics${lastUpdated ? ` · Last synced ${formatRelativeTime(lastUpdated.toISOString())}` : ''}`}
          message={loadError} onRetry={triggerRefresh} retryLabel="Retry now"
        />
      )}

      <Card className="p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3 min-w-0">
          <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${isOffline ? 'border-rose-500/30 bg-rose-500/12 text-rose-500' : isHa ? 'border-indigo-500/30 bg-indigo-500/12 text-indigo-400' : 'border-emerald-500/30 bg-emerald-500/12 text-emerald-500'}`}>
            {isHa ? <Crown className="h-5 w-5" /> : <Activity className="h-5 w-5" />}
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold">{isHa ? 'PostgreSQL Active-Active HA Control Plane' : 'Standalone / Local Control Plane'}</span>
              <Badge pill tone={healthBadge.tone}>{healthBadge.label}</Badge>
              {isHa && !isOffline && (
                <Badge pill tone="amber">
                  {metrics?.is_reconcile_leader ? 'Reconciler Leader' : 'Standby Replica'} · {metrics?.active_controllers ?? readiness?.active_controllers ?? 1} Active
                </Badge>
              )}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 dark:text-slate-400 font-mono">
              <span className="break-all">controller={metrics?.controller_id ?? readiness?.controller_id ?? '—'}</span>
              <span>store={bootstrap?.store_configured ? 'object_store' : 'local_only'}</span>
              <span>metrics={bootstrap?.metrics_enabled ? 'prometheus' : 'disabled'}</span>
              <span>mcp={bootstrap?.mcp_exposed ? 'enabled' : 'disabled'}</span>
            </div>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Link to="/sandboxes" className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 whitespace-nowrap"><Box className="h-3.5 w-3.5" /> {isAdmin ? 'Manage Sandboxes' : 'Browse Sandboxes'}</Link>
          <Link to="/images" className="inline-flex items-center gap-1.5 rounded-lg border border-hairline px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"><Layers className="h-3.5 w-3.5" /> {isAdmin ? 'Pull OCI Image' : 'Browse Images'}</Link>
          {safeGrafanaUrl && (
            <a href={safeGrafanaUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-500/20 whitespace-nowrap">
              <ExternalLink className="h-3.5 w-3.5" /> {t('obs.openGrafana')}
            </a>
          )}
        </div>
      </Card>

      {!metrics && loadError ? (
        <Card role="alert" className="p-8 text-center space-y-3 border-rose-500/30">
          <AlertTriangle className="mx-auto h-8 w-8 text-rose-500" />
          <div className="text-sm font-semibold">Failed to load cluster metrics</div>
          <p className="mx-auto max-w-md text-xs text-slate-600 dark:text-slate-400 break-words">{loadError}</p>
          <div className="pt-1"><Btn variant="primary" size="md" onClick={triggerRefresh}><RefreshCw className="h-3.5 w-3.5" /> Retry connection</Btn></div>
        </Card>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Card className="p-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400"><span>Running Sandboxes</span><Box className="h-4 w-4 text-emerald-500" /></div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tracking-tight">{loading && !metrics ? '—' : (metrics?.sandboxes_running ?? 0)}</span>
                <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">/ {metrics?.max_running_sandboxes ?? metrics?.sandboxes_total ?? 0} {metrics?.max_running_sandboxes ? 'cap' : 'total'}</span>
              </div>
              {capPct !== null
                ? <div className="mt-2.5"><ProgressBar pct={capPct} color={capPct >= 90 ? 'bg-rose-500' : 'bg-emerald-500'} /></div>
                : <div className="mt-2"><Sparkline data={history.map((h) => h.running)} color="#10b981" height={24} /></div>}
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400"><span>Hibernated &amp; Warm Pool</span><Sparkles className="h-4 w-4 text-cyan-500" /></div>
              <div className="mt-2 grid grid-cols-2 gap-3 font-mono">
                <div>
                  <div className="text-2xl font-semibold text-indigo-600 dark:text-indigo-400 leading-none">{loading && !metrics ? '—' : (metrics?.sandboxes_hibernated ?? 0)}</div>
                  <div className="mt-1 text-[11px] font-sans text-slate-500 dark:text-slate-400">Hibernated</div>
                </div>
                <div>
                  <div className="text-2xl font-semibold text-cyan-600 dark:text-cyan-400 leading-none">{loading && !metrics ? '—' : (metrics?.sandboxes_warm_pooled ?? 0)}</div>
                  <div className="mt-1 text-[11px] font-sans text-slate-500 dark:text-slate-400">Warm Pooled</div>
                </div>
              </div>
              <div className="mt-2.5 pt-2 border-t border-hairline flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span>Warm claims: {metrics?.warm_pool_claims_total ?? 0}</span>
                <span>Auto-hibernated: {metrics?.auto_hibernations_total ?? 0}</span>
              </div>
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400"><span>Worker Nodes</span><Server className="h-4 w-4 text-sky-500" /></div>
              <div className="mt-2 flex items-baseline gap-2 font-mono">
                <span className="text-2xl font-semibold text-emerald-600 dark:text-emerald-400">{loading && !metrics ? '—' : (metrics?.nodes_ready ?? 0)}</span>
                <span className="text-xs text-slate-500 dark:text-slate-400">/ {metrics?.nodes_total ?? 0} ready</span>
              </div>
              <div className="mt-4 pt-2 border-t border-hairline flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span>Coalesced wakes: {metrics?.singleflight_coalesced_total ?? 0}</span>
                <Link to="/nodes" className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium">Inspect →</Link>
              </div>
            </Card>

            <Card className="p-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400"><span>MCP &amp; Rate Guard</span><Zap className="h-4 w-4 text-amber-500" /></div>
              <div className="mt-2 flex items-baseline gap-2 font-mono">
                <span className="text-2xl font-semibold">{loading && !metrics ? '—' : (metrics?.mcp_tool_calls_total ?? 0)}</span>
                <span className="text-xs text-slate-500 dark:text-slate-400">MCP calls ({metrics?.sandbox_types_total ?? 0} types)</span>
              </div>
              <div className="mt-4 pt-2 border-t border-hairline flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span className={(metrics?.mcp_tool_errors_total ?? 0) > 0 ? 'text-rose-600 dark:text-rose-400 font-medium' : ''}>MCP errors: {metrics?.mcp_tool_errors_total ?? 0}</span>
                <span className={(metrics?.rate_limited_rejections_total ?? 0) > 0 ? 'text-amber-600 dark:text-amber-400 font-medium' : ''}>429 rejected: {metrics?.rate_limited_rejections_total ?? 0}</span>
              </div>
            </Card>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <Card className="p-4 space-y-4">
              <div className="flex items-center justify-between gap-3">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">Runtime Telemetry</h2>
                <Link to="/audit" className="text-xs text-emerald-700 dark:text-emerald-400 hover:underline inline-flex items-center gap-1 shrink-0 font-medium">/metrics <ArrowRight className="h-3 w-3" /></Link>
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                {teleTiles.map((tile) => (
                  <div key={tile.label} className="surface-subtle rounded-lg p-3">
                    <div className="flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">{tile.icon}<span>{tile.label}</span></div>
                    <div className="mt-1 font-mono text-sm font-semibold truncate" title={tile.title}>{tile.val}</div>
                    <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400 truncate">{tile.sub}</div>
                  </div>
                ))}
              </div>
              {isHa && (
                <div className="surface-subtle rounded-lg p-3 flex items-center justify-between">
                  <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400"><HardDrive className="h-3.5 w-3.5 text-indigo-400" /><span>PG Pool Connections</span></div>
                  <span className="font-mono text-xs font-medium">{pgInUse} in-use / {pgMax || '—'} max</span>
                </div>
              )}
              <div>
                <div className="mb-1 flex items-center justify-between gap-2 text-[11px] text-slate-600 dark:text-slate-400">
                  <span>Workload API Requests (excl. UI polls)</span>
                  <span className="font-mono font-medium shrink-0">{apiWorkloadReqs} total</span>
                </div>
                <Sparkline data={history.map((h) => h.apiReqsDelta)} color="#38bdf8" height={32} />
              </div>
            </Card>

            <Card className="p-4 lg:col-span-2 flex flex-col min-w-0">
              <div className="flex items-center justify-between mb-3 gap-2">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">Recent Control Plane Audit Activity</h2>
                <Link to="/audit" className="text-xs text-emerald-700 dark:text-emerald-400 hover:underline inline-flex items-center gap-1 shrink-0 font-medium">View all <ArrowRight className="h-3 w-3" /></Link>
              </div>
              {audit.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center py-10 text-center text-xs text-slate-500 dark:text-slate-400">
                  No audit events recorded yet. Operations on profiles, images, nodes, and sandboxes will appear here.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-hairline text-[11px] text-slate-600 dark:text-slate-400">
                        <th className="py-2 pr-3 font-medium">Time</th><th className="py-2 pr-3 font-medium">Kind</th>
                        <th className="py-2 pr-3 font-medium">{t('audit.actor')}</th>
                        <th className="py-2 pr-3 font-medium">Target</th><th className="py-2 font-medium">Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                      {audit.map((ev, i) => (
                        <tr key={`${ev.id ?? ev.timestamp}-${i}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">{formatRelativeTime(ev.timestamp)}</td>
                          <td className="py-2 pr-3 whitespace-nowrap"><span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[11px]">{ev.kind}</span></td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-indigo-700 dark:text-indigo-300 whitespace-nowrap">{ev.actor ?? <span className="text-slate-400">—</span>}</td>
                          <td className="py-2 pr-3 font-mono text-[11px] whitespace-nowrap">
                            {ev.sandbox_id ? <Link to={`/sandboxes/${encodeURIComponent(ev.sandbox_id)}`} className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium">{ev.sandbox_id}</Link>
                              : ev.node_id ? <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline font-medium">{ev.node_id}</Link>
                              : <span className="text-slate-400">—</span>}
                          </td>
                          <td className="py-2 text-slate-700 dark:text-slate-300 max-w-md truncate">{ev.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}
