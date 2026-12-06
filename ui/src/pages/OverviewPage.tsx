import { useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Box,
  Cpu,
  Crown,
  ExternalLink,
  Flame,
  HardDrive,
  Layers,
  RefreshCw,
  Server,
  ShieldAlert,
  Sparkles,
  Zap,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../api/client';
import {
  getHistogramStats,
  parsePrometheusText,
  sumMetric,
  sumMetricExcluding,
  type HistogramStats,
  type PromMetricFamily,
} from '../api/prometheus';
import type { AuditEventView, MetricsSnapshot } from '../api/types';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { useObservability } from '../state/observability';
import { usePolling } from '../state/polling';
import { useToast } from '../state/toast';
import { Sparkline } from '../components/Sparkline';
import { formatDurationMs, formatRelativeTime } from '../utils/format';

interface HistoryPoint {
  running: number;
  apiReqsDelta: number;
}

const UI_AND_PROBE_ROUTES = new Set([
  '/',
  '/ui',
  '/ui/',
  '/ui/{*path}',
  '/v1/ui/bootstrap',
  '/v1/readyz',
  '/v1/healthz',
  '/v1/metrics',
  '/metrics',
  '/v1/audit',
]);

function renderLatencyPrimary(stats: HistogramStats): { value: string; sub: string } {
  if (stats.count === 0) {
    return { value: '—', sub: 'No samples yet' };
  }
  if (stats.count < 5) {
    return {
      value: `${formatDurationMs(stats.avgMs)} avg`,
      sub: `Exact mean (n=${stats.count})`,
    };
  }
  return {
    value: `${formatDurationMs(stats.p50Ms)} / ${formatDurationMs(stats.p95Ms)}`,
    sub: `p50 / p95 · avg ${formatDurationMs(stats.avgMs)} (n=${stats.count})`,
  };
}

export function OverviewPage() {
  const { bootstrap } = useAuth();
  const { t } = useI18n();
  const { safeGrafanaUrl } = useObservability();
  const {
    tick,
    lastUpdated,
    readiness,
    connectionState,
    markUpdated,
    triggerRefresh,
    reportReachabilityFailure,
    reportReachabilitySuccess,
  } = usePolling();
  const { pushError } = useToast();

  const [metrics, setMetrics] = useState<MetricsSnapshot | null>(null);
  const [promFamilies, setPromFamilies] = useState<PromMetricFamily[]>([]);
  const [audit, setAudit] = useState<AuditEventView[]>([]);
  const [history, setHistory] = useState<HistoryPoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const prevApiTotalRef = useRef<number | null>(null);
  const hadErrorRef = useRef(false);

  useEffect(() => {
    const ac = new AbortController();
    const load = async () => {
      try {
        const [mRes, aRes, pRes] = await Promise.allSettled([
          api.metrics(undefined, ac.signal),
          api.listAudit({ limit: 12 }, ac.signal),
          bootstrap?.metrics_enabled
            ? api.prometheusText(ac.signal)
            : Promise.resolve(''),
        ]);
        if (ac.signal.aborted) return;

        let parsedProm: PromMetricFamily[] = [];
        if (pRes.status === 'fulfilled' && pRes.value) {
          parsedProm = parsePrometheusText(pRes.value);
          setPromFamilies(parsedProm);
        }
        if (aRes.status === 'fulfilled') {
          setAudit(aRes.value.events);
        }

        if (mRes.status === 'fulfilled') {
          const snap = mRes.value;
          setMetrics(snap);
          setLoadError(null);
          hadErrorRef.current = false;
          markUpdated();
          reportReachabilitySuccess();

          const apiTotal = sumMetricExcluding(
            parsedProm,
            'rsandboxd_http_requests_total',
            'route',
            UI_AND_PROBE_ROUTES,
          );
          const delta =
            prevApiTotalRef.current === null
              ? 0
              : Math.max(0, apiTotal - prevApiTotalRef.current);
          prevApiTotalRef.current = apiTotal;

          setHistory((prev) => [
            ...prev.slice(-59),
            {
              running: snap.sandboxes_running,
              apiReqsDelta: delta,
            },
          ]);
        } else if (!isAbortError(mRes.reason)) {
          const msg = describeError(mRes.reason);
          setLoadError(msg);
          reportReachabilityFailure(mRes.reason);
          // Notify once per outage instead of spamming a toast on every poll tick
          if (!hadErrorRef.current) {
            hadErrorRef.current = true;
            pushError('Failed to load cluster metrics', mRes.reason, 'overview-metrics-error');
          }
        }
      } finally {
        if (!ac.signal.aborted) setLoading(false);
      }
    };
    void load();
    return () => ac.abort();
  }, [
    tick,
    bootstrap?.metrics_enabled,
    markUpdated,
    pushError,
    reportReachabilityFailure,
    reportReachabilitySuccess,
  ]);

  const execStats = getHistogramStats(promFamilies, 'rsandboxd_exec_duration_seconds');
  const wakeStats = getHistogramStats(promFamilies, 'rsandboxd_wake_duration_seconds');
  const execDisp = renderLatencyPrimary(execStats);
  const wakeDisp = renderLatencyPrimary(wakeStats);

  const oomKills = sumMetric(promFamilies, 'rsandboxd_exec_oom_kills_total');
  const pidsRejected = sumMetric(promFamilies, 'rsandboxd_exec_pids_rejected_total');
  const ociPulls = sumMetric(promFamilies, 'rsandbox_oci_image_pulls_total');
  const netBlocked = sumMetric(promFamilies, 'rsandbox_net_gateway_events_total', {
    action: 'block',
  });
  const pgInUse = sumMetric(promFamilies, 'rsandboxd_pg_pool_connections', { state: 'in_use' });
  const pgMax = sumMetric(promFamilies, 'rsandboxd_pg_pool_connections', { state: 'max' });
  const apiWorkloadReqs = sumMetricExcluding(
    promFamilies,
    'rsandboxd_http_requests_total',
    'route',
    UI_AND_PROBE_ROUTES,
  );

  const isHa =
    (metrics?.ha_mode ?? readiness?.ha_mode ?? bootstrap?.ha_mode) === 'postgres_active_active';
  const capPct =
    metrics?.max_running_sandboxes && metrics.max_running_sandboxes > 0
      ? Math.min(100, Math.round((metrics.sandboxes_running / metrics.max_running_sandboxes) * 100))
      : null;

  const isOffline = connectionState === 'offline' || !!loadError;
  const healthBadge = isOffline
    ? {
        label: 'Unreachable',
        cls: 'bg-rose-500/15 border-rose-500/30 text-rose-700 dark:text-rose-300',
      }
    : connectionState === 'degraded' || readiness?.ok === false
      ? {
          label: 'Degraded',
          cls: 'bg-amber-500/15 border-amber-500/30 text-amber-700 dark:text-amber-300',
        }
      : loading && !metrics
        ? {
            label: 'Connecting…',
            cls: 'bg-slate-500/15 border-slate-500/30 text-slate-600 dark:text-slate-300',
          }
        : {
            label: 'Healthy',
            cls: 'bg-emerald-500/12 border-emerald-500/25 text-emerald-700 dark:text-emerald-300',
          };

  return (
    <div className="space-y-5">
      {/* Inline Stale / Error Banner when metrics fail on subsequent polls */}
      {loadError && metrics && (
        <div
          role="alert"
          className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0 mt-0.5" />
            <div className="min-w-0">
              <div className="font-semibold">
                Showing stale cluster metrics
                {lastUpdated ? ` · Last synced ${formatRelativeTime(lastUpdated.toISOString())}` : ''}
              </div>
              <div className="mt-0.5 opacity-90 break-words">{loadError}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={triggerRefresh}
            className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 font-medium text-white hover:bg-amber-500 cursor-pointer shrink-0"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retry now
          </button>
        </div>
      )}

      {/* Topology & Health Banner */}
      <div className="surface-card rounded-xl p-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3 min-w-0">
          <div
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${
              isOffline
                ? 'border-rose-500/30 bg-rose-500/12 text-rose-500'
                : isHa
                  ? 'border-indigo-500/30 bg-indigo-500/12 text-indigo-400'
                  : 'border-emerald-500/30 bg-emerald-500/12 text-emerald-500'
            }`}
          >
            {isHa ? <Crown className="h-5 w-5" /> : <Activity className="h-5 w-5" />}
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-semibold">
                {isHa
                  ? 'PostgreSQL Active-Active HA Control Plane'
                  : 'Standalone / Local Control Plane'}
              </span>
              <span
                className={`rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${healthBadge.cls}`}
              >
                {healthBadge.label}
              </span>
              {isHa && !isOffline && (
                <span className="rounded-full bg-amber-500/12 border border-amber-500/25 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300 whitespace-nowrap">
                  {metrics?.is_reconcile_leader ? 'Reconciler Leader' : 'Standby Replica'} ·{' '}
                  {metrics?.active_controllers ?? readiness?.active_controllers ?? 1} Active
                </span>
              )}
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 dark:text-slate-400 font-mono">
              <span className="break-all">
                controller={metrics?.controller_id ?? readiness?.controller_id ?? '—'}
              </span>
              <span>store={bootstrap?.store_configured ? 'object_store' : 'local_only'}</span>
              <span>metrics={bootstrap?.metrics_enabled ? 'prometheus' : 'disabled'}</span>
              <span>mcp={bootstrap?.mcp_exposed ? 'enabled' : 'disabled'}</span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Link
            to="/sandboxes"
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 whitespace-nowrap"
          >
            <Box className="h-3.5 w-3.5" />
            Manage Sandboxes
          </Link>
          <Link
            to="/images"
            className="inline-flex items-center gap-1.5 rounded-lg border border-hairline px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            <Layers className="h-3.5 w-3.5" />
            Pull OCI Image
          </Link>
          {safeGrafanaUrl && (
            <a
              href={safeGrafanaUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-500/20 whitespace-nowrap"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              {t('obs.openGrafana')}
            </a>
          )}
        </div>
      </div>

      {/* Initial Load Failure State (never display fabricated 0/0 KPIs when initial fetch failed) */}
      {!metrics && loadError ? (
        <div
          role="alert"
          className="surface-card rounded-xl p-8 text-center space-y-3 border-rose-500/30"
        >
          <AlertTriangle className="mx-auto h-8 w-8 text-rose-500" />
          <div className="text-sm font-semibold">Failed to load cluster metrics</div>
          <p className="mx-auto max-w-md text-xs text-slate-600 dark:text-slate-400 break-words">
            {loadError}
          </p>
          <div className="pt-1">
            <button
              type="button"
              onClick={triggerRefresh}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-2 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Retry connection
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* Primary KPI Grid */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <div className="surface-card rounded-xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                <span>Running Sandboxes</span>
                <Box className="h-4 w-4 text-emerald-500" />
              </div>
              <div className="mt-2 flex items-baseline gap-2">
                <span className="text-2xl font-semibold font-mono tracking-tight">
                  {loading && !metrics ? '—' : (metrics?.sandboxes_running ?? 0)}
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                  / {metrics?.max_running_sandboxes ?? metrics?.sandboxes_total ?? 0}{' '}
                  {metrics?.max_running_sandboxes ? 'cap' : 'total'}
                </span>
              </div>
              {capPct !== null ? (
                <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className={`h-full rounded-full ${capPct >= 90 ? 'bg-rose-500' : 'bg-emerald-500'}`}
                    style={{ width: `${capPct}%` }}
                  />
                </div>
              ) : (
                <div className="mt-2">
                  <Sparkline data={history.map((h) => h.running)} color="#10b981" height={24} />
                </div>
              )}
            </div>

            <div className="surface-card rounded-xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                <span>Hibernated &amp; Warm Pool</span>
                <Sparkles className="h-4 w-4 text-cyan-500" />
              </div>
              <div className="mt-2 grid grid-cols-2 gap-3 font-mono">
                <div>
                  <div className="text-2xl font-semibold text-indigo-600 dark:text-indigo-400 leading-none">
                    {loading && !metrics ? '—' : (metrics?.sandboxes_hibernated ?? 0)}
                  </div>
                  <div className="mt-1 text-[11px] font-sans text-slate-500 dark:text-slate-400">
                    Hibernated
                  </div>
                </div>
                <div>
                  <div className="text-2xl font-semibold text-cyan-600 dark:text-cyan-400 leading-none">
                    {loading && !metrics ? '—' : (metrics?.sandboxes_warm_pooled ?? 0)}
                  </div>
                  <div className="mt-1 text-[11px] font-sans text-slate-500 dark:text-slate-400">
                    Warm Pooled
                  </div>
                </div>
              </div>
              <div className="mt-2.5 pt-2 border-t border-hairline flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span>Warm claims: {metrics?.warm_pool_claims_total ?? 0}</span>
                <span>Auto-hibernated: {metrics?.auto_hibernations_total ?? 0}</span>
              </div>
            </div>

            <div className="surface-card rounded-xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                <span>Worker Nodes</span>
                <Server className="h-4 w-4 text-sky-500" />
              </div>
              <div className="mt-2 flex items-baseline gap-2 font-mono">
                <span className="text-2xl font-semibold text-emerald-600 dark:text-emerald-400">
                  {loading && !metrics ? '—' : (metrics?.nodes_ready ?? 0)}
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  / {metrics?.nodes_total ?? 0} ready
                </span>
              </div>
              <div className="mt-4 pt-2 border-t border-hairline flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span>Coalesced wakes: {metrics?.singleflight_coalesced_total ?? 0}</span>
                <Link
                  to="/nodes"
                  className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium"
                >
                  Inspect →
                </Link>
              </div>
            </div>

            <div className="surface-card rounded-xl p-4">
              <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400">
                <span>MCP &amp; Rate Guard</span>
                <Zap className="h-4 w-4 text-amber-500" />
              </div>
              <div className="mt-2 flex items-baseline gap-2 font-mono">
                <span className="text-2xl font-semibold">
                  {loading && !metrics ? '—' : (metrics?.mcp_tool_calls_total ?? 0)}
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  MCP calls ({metrics?.sandbox_types_total ?? 0} types)
                </span>
              </div>
              <div className="mt-4 pt-2 border-t border-hairline flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                <span
                  className={
                    (metrics?.mcp_tool_errors_total ?? 0) > 0
                      ? 'text-rose-600 dark:text-rose-400 font-medium'
                      : ''
                  }
                >
                  MCP errors: {metrics?.mcp_tool_errors_total ?? 0}
                </span>
                <span
                  className={
                    (metrics?.rate_limited_rejections_total ?? 0) > 0
                      ? 'text-amber-600 dark:text-amber-400 font-medium'
                      : ''
                  }
                >
                  429 rejected: {metrics?.rate_limited_rejections_total ?? 0}
                </span>
              </div>
            </div>
          </div>

          {/* Telemetry Strip + Recent Audit Grid */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {/* Runtime & Prometheus Telemetry */}
            <div className="surface-card rounded-xl p-4 space-y-4">
              <div className="flex items-center justify-between gap-3">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                  Runtime Telemetry
                </h2>
                <Link
                  to="/audit"
                  className="text-xs text-emerald-700 dark:text-emerald-400 hover:underline inline-flex items-center gap-1 shrink-0 font-medium"
                >
                  /metrics <ArrowRight className="h-3 w-3" />
                </Link>
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <div className="surface-subtle rounded-lg p-3">
                  <div className="flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    <Cpu className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                    <span>Exec Latency</span>
                  </div>
                  <div className="mt-1 font-mono text-sm font-semibold truncate" title={execDisp.value}>
                    {execDisp.value}
                  </div>
                  <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400 truncate">
                    {execDisp.sub}
                  </div>
                </div>

                <div className="surface-subtle rounded-lg p-3">
                  <div className="flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    <Zap className="h-3.5 w-3.5 text-cyan-500 shrink-0" />
                    <span>Wake Latency</span>
                  </div>
                  <div className="mt-1 font-mono text-sm font-semibold truncate" title={wakeDisp.value}>
                    {wakeDisp.value}
                  </div>
                  <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400 truncate">
                    {wakeDisp.sub}
                  </div>
                </div>

                <div className="surface-subtle rounded-lg p-3">
                  <div className="flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    <Flame className="h-3.5 w-3.5 text-rose-500 shrink-0" />
                    <span>OOM / PIDs Cap</span>
                  </div>
                  <div className="mt-1 font-mono text-sm font-semibold">
                    <span className={oomKills > 0 ? 'text-rose-500' : ''}>{oomKills}</span>
                    <span className="text-slate-400"> / </span>
                    <span className={pidsRejected > 0 ? 'text-amber-500' : ''}>{pidsRejected}</span>
                  </div>
                  <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400">
                    cgroups v2 events
                  </div>
                </div>

                <div className="surface-subtle rounded-lg p-3">
                  <div className="flex items-center gap-1.5 text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                    <ShieldAlert className="h-3.5 w-3.5 text-amber-500 shrink-0" />
                    <span>NetGW / OCI</span>
                  </div>
                  <div className="mt-1 font-mono text-sm font-semibold">
                    {netBlocked} <span className="text-slate-400">/</span> {ociPulls}
                  </div>
                  <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400">
                    blocked / pulls
                  </div>
                </div>
              </div>

              {isHa && (
                <div className="surface-subtle rounded-lg p-3 flex items-center justify-between">
                  <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                    <HardDrive className="h-3.5 w-3.5 text-indigo-400" />
                    <span>PG Pool Connections</span>
                  </div>
                  <span className="font-mono text-xs font-medium">
                    {pgInUse} in-use / {pgMax || '—'} max
                  </span>
                </div>
              )}

              <div>
                <div className="mb-1 flex items-center justify-between gap-2 text-[11px] text-slate-600 dark:text-slate-400">
                  <span>Workload API Requests (excl. UI polls)</span>
                  <span className="font-mono font-medium shrink-0">{apiWorkloadReqs} total</span>
                </div>
                <Sparkline
                  data={history.map((h) => h.apiReqsDelta)}
                  color="#38bdf8"
                  height={32}
                />
              </div>
            </div>

            {/* Recent Audit Events */}
            <div className="surface-card rounded-xl p-4 lg:col-span-2 flex flex-col min-w-0">
              <div className="flex items-center justify-between mb-3 gap-2">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
                  Recent Control Plane Audit Activity
                </h2>
                <Link
                  to="/audit"
                  className="text-xs text-emerald-700 dark:text-emerald-400 hover:underline inline-flex items-center gap-1 shrink-0 font-medium"
                >
                  View all <ArrowRight className="h-3 w-3" />
                </Link>
              </div>

              {audit.length === 0 ? (
                <div className="flex-1 flex flex-col items-center justify-center py-10 text-center text-xs text-slate-500 dark:text-slate-400 gap-2">
                  <p>
                    No audit events recorded yet. Operations on profiles, images, nodes, and
                    sandboxes will appear here.
                  </p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-hairline text-[11px] text-slate-600 dark:text-slate-400">
                        <th className="py-2 pr-3 font-medium">Time</th>
                        <th className="py-2 pr-3 font-medium">Kind</th>
                        <th className="py-2 pr-3 font-medium">Target</th>
                        <th className="py-2 font-medium">Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                      {audit.map((ev, i) => (
                        <tr
                          key={`${ev.id ?? ev.timestamp}-${i}`}
                          className="hover:bg-slate-50 dark:hover:bg-slate-800/30"
                        >
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {formatRelativeTime(ev.timestamp)}
                          </td>
                          <td className="py-2 pr-3 whitespace-nowrap">
                            <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[11px]">
                              {ev.kind}
                            </span>
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] whitespace-nowrap">
                            {ev.sandbox_id ? (
                              <Link
                                to={`/sandboxes/${encodeURIComponent(ev.sandbox_id)}`}
                                className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium"
                              >
                                {ev.sandbox_id}
                              </Link>
                            ) : ev.node_id ? (
                              <Link
                                to="/nodes"
                                className="text-sky-700 dark:text-sky-400 hover:underline font-medium"
                              >
                                {ev.node_id}
                              </Link>
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                          <td className="py-2 text-slate-700 dark:text-slate-300 max-w-md truncate">
                            {ev.detail}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
