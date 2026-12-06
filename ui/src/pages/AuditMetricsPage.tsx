import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Download,
  ExternalLink,
  FileText,
  Filter,
  Link2,
  RefreshCw,
  Search,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../api/client';
import { parsePrometheusText, type PromMetricFamily } from '../api/prometheus';
import type { AuditEventView } from '../api/types';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { useObservability } from '../state/observability';
import { usePolling } from '../state/polling';
import { useToast } from '../state/toast';
import { CopyButton } from '../components/CopyButton';
import { formatTimestamp } from '../utils/format';

const KNOWN_AUDIT_KINDS = [
  '',
  'sandbox.create',
  'sandbox.warm_claim',
  'sandbox.running',
  'sandbox.update',
  'sandbox.shutdown',
  'sandbox.migrate',
  'sandbox.pty_ticket',
  'image.pull',
  'image.delete',
  'snapshot.create',
  'snapshot.restore',
  'snapshot.delete',
  'profile.upsert',
  'profile.delete',
  'type.upsert',
  'type.delete',
  'node.register',
  'node.drain',
  'node.uncordon',
  'mcp.tool_call',
  'keychain.set',
  'keychain.get',
  'keychain.get_many',
  'keychain.delete',
];

interface AuditFilterState {
  kind: string;
  sandboxId: string;
  nodeId: string;
}

const EMPTY_FILTER: AuditFilterState = { kind: '', sandboxId: '', nodeId: '' };

export function AuditMetricsPage() {
  const { bootstrap } = useAuth();
  const { t } = useI18n();
  const { safeGrafanaUrl, setSettingsOpen } = useObservability();
  const { tick, markUpdated, reportReachabilityFailure, reportReachabilitySuccess } = usePolling();
  const { pushError } = useToast();

  const [tab, setTab] = useState<'audit' | 'metrics'>('audit');

  // Audit filter draft vs applied (so Clear deterministically triggers a fresh unfiltered fetch)
  const [draftKind, setDraftKind] = useState('');
  const [draftSandbox, setDraftSandbox] = useState('');
  const [draftNode, setDraftNode] = useState('');
  const [appliedFilter, setAppliedFilter] = useState<AuditFilterState>(EMPTY_FILTER);
  const [auditReloadSeq, setAuditReloadSeq] = useState(0);

  const [events, setEvents] = useState<AuditEventView[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loadingAudit, setLoadingAudit] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  // Prometheus state
  const [rawProm, setRawProm] = useState('');
  const [promLoaded, setPromLoaded] = useState(false);
  const [promError, setPromError] = useState<string | null>(null);
  const [promSearch, setPromSearch] = useState('');
  const [promViewMode, setPromViewMode] = useState<'grouped' | 'raw'>('grouped');
  const [expandedFam, setExpandedFam] = useState<Record<string, boolean>>({});
  const [loadingProm, setLoadingProm] = useState(false);

  // Fetch audit events whenever tab/tick/appliedFilter/manual reload changes
  useEffect(() => {
    if (tab !== 'audit') return;
    const ac = new AbortController();
    setLoadingAudit(true);
    void api
      .listAudit(
        {
          limit: 100,
          kind: appliedFilter.kind || undefined,
          sandbox_id: appliedFilter.sandboxId || undefined,
          node_id: appliedFilter.nodeId || undefined,
        },
        ac.signal,
      )
      .then((res) => {
        if (ac.signal.aborted) return;
        setEvents(res.events);
        setHasMore(res.has_more);
        setAuditError(null);
        markUpdated();
        reportReachabilitySuccess();
      })
      .catch((err) => {
        if (ac.signal.aborted || isAbortError(err)) return;
        setAuditError(describeError(err));
        reportReachabilityFailure(err);
        pushError('Failed to load audit events', err, 'audit-load-error');
      })
      .finally(() => {
        if (!ac.signal.aborted) setLoadingAudit(false);
      });
    return () => ac.abort();
  }, [
    tab,
    tick,
    appliedFilter,
    auditReloadSeq,
    markUpdated,
    pushError,
    reportReachabilityFailure,
    reportReachabilitySuccess,
  ]);

  const loadOlderAudit = async () => {
    if (events.length === 0) return;
    setLoadingMore(true);
    try {
      const res = await api.listAudit({
        limit: 100,
        kind: appliedFilter.kind || undefined,
        sandbox_id: appliedFilter.sandboxId || undefined,
        node_id: appliedFilter.nodeId || undefined,
        before_ts: events[events.length - 1].timestamp,
      });
      setEvents((prev) => [...prev, ...res.events]);
      setHasMore(res.has_more);
      setAuditError(null);
    } catch (err) {
      if (!isAbortError(err)) {
        pushError('Failed to load older events', err);
      }
    } finally {
      setLoadingMore(false);
    }
  };

  // Fetch Prometheus metrics when metrics tab is active
  useEffect(() => {
    if (tab !== 'metrics' || !bootstrap?.metrics_enabled) return;
    const ac = new AbortController();
    setLoadingProm(true);
    void api
      .prometheusText(ac.signal)
      .then((text) => {
        if (ac.signal.aborted) return;
        setRawProm(text);
        setPromLoaded(true);
        setPromError(null);
        reportReachabilitySuccess();
      })
      .catch((err) => {
        if (ac.signal.aborted || isAbortError(err)) return;
        setPromError(describeError(err));
        reportReachabilityFailure(err);
        pushError('Failed to scrape /metrics', err, 'metrics-scrape-error');
      })
      .finally(() => {
        if (!ac.signal.aborted) setLoadingProm(false);
      });
    return () => ac.abort();
  }, [
    tab,
    tick,
    bootstrap?.metrics_enabled,
    pushError,
    reportReachabilityFailure,
    reportReachabilitySuccess,
  ]);

  const families = useMemo(() => parsePrometheusText(rawProm), [rawProm]);
  const filteredFamilies = useMemo(() => {
    const q = promSearch.trim().toLowerCase();
    if (!q) return families;
    return families.filter(
      (f) =>
        f.name.toLowerCase().includes(q) ||
        f.help.toLowerCase().includes(q) ||
        f.samples.some((s) => s.rawLine.toLowerCase().includes(q)),
    );
  }, [families, promSearch]);

  const hasAnyFilter = Boolean(
    draftKind ||
      draftSandbox.trim() ||
      draftNode.trim() ||
      appliedFilter.kind ||
      appliedFilter.sandboxId ||
      appliedFilter.nodeId,
  );

  const handleApplyFilters = (e: React.FormEvent) => {
    e.preventDefault();
    setAppliedFilter({
      kind: draftKind,
      sandboxId: draftSandbox.trim(),
      nodeId: draftNode.trim(),
    });
    setAuditReloadSeq((s) => s + 1);
  };

  const handleClearFilters = () => {
    setDraftKind('');
    setDraftSandbox('');
    setDraftNode('');
    setAppliedFilter(EMPTY_FILTER);
    setAuditReloadSeq((s) => s + 1);
  };

  const manualScrape = async () => {
    if (!bootstrap?.metrics_enabled) return;
    setLoadingProm(true);
    try {
      const text = await api.prometheusText();
      setRawProm(text);
      setPromLoaded(true);
      setPromError(null);
      reportReachabilitySuccess();
    } catch (err) {
      setPromError(describeError(err));
      pushError('Failed to scrape /metrics', err);
    } finally {
      setLoadingProm(false);
    }
  };

  const downloadProm = () => {
    const blob = new Blob([rawProm], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rsandboxd-metrics-${Date.now()}.prom`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="tablist"
          aria-label="Audit and metrics views"
          className="inline-flex rounded-lg border border-hairline bg-white dark:bg-[#12161f] p-0.5 text-xs"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'audit'}
            onClick={() => setTab('audit')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
              tab === 'audit'
                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <FileText className="h-3.5 w-3.5" />
            Audit Log
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'metrics'}
            onClick={() => setTab('metrics')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
              tab === 'metrics'
                ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
            }`}
          >
            <Activity className="h-3.5 w-3.5" />
            Prometheus /metrics{promLoaded ? ` (${families.length})` : ''}
          </button>
        </div>

        <div className="flex items-center gap-2 text-xs">
          {safeGrafanaUrl ? (
            <a
              href={safeGrafanaUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-500/20"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              {t('obs.openGrafana')}
            </a>
          ) : (
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-hairline px-3 py-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <Link2 className="h-3.5 w-3.5" />
              {t('topbar.obsSettings')}
            </button>
          )}
        </div>
      </div>

      {tab === 'audit' ? (
        <div className="space-y-3">
          {/* Filter Bar */}
          <form
            onSubmit={handleApplyFilters}
            className="surface-card rounded-xl p-3 flex flex-wrap items-center gap-2 text-xs"
          >
            <Filter className="h-3.5 w-3.5 text-slate-400 hidden sm:block shrink-0" />
            <select
              aria-label="Filter by audit event kind"
              value={draftKind}
              onChange={(e) => {
                const nextKind = e.target.value;
                setDraftKind(nextKind);
                setAppliedFilter((prev) => ({ ...prev, kind: nextKind }));
              }}
              className="w-full sm:w-auto rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs"
            >
              <option value="">All event kinds</option>
              {KNOWN_AUDIT_KINDS.filter(Boolean).map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>

            <input
              type="text"
              aria-label="Filter by sandbox ID"
              value={draftSandbox}
              onChange={(e) => setDraftSandbox(e.target.value)}
              placeholder="Filter sandbox_id…"
              className="w-full sm:w-48 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs"
            />
            <input
              type="text"
              aria-label="Filter by node ID"
              value={draftNode}
              onChange={(e) => setDraftNode(e.target.value)}
              placeholder="Filter node_id…"
              className="w-full sm:w-40 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs"
            />

            <div className="flex items-center gap-2">
              <button
                type="submit"
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-500 cursor-pointer"
              >
                Apply
              </button>
              {hasAnyFilter && (
                <button
                  type="button"
                  onClick={handleClearFilters}
                  className="rounded-lg border border-hairline px-2.5 py-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Clear
                </button>
              )}
            </div>
          </form>

          {auditError && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-300 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="flex items-center gap-2 min-w-0">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span className="break-words">{auditError}</span>
              </div>
              <button
                type="button"
                onClick={() => setAuditReloadSeq((s) => s + 1)}
                className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1 font-medium text-white hover:bg-rose-500 cursor-pointer shrink-0"
              >
                <RefreshCw className="h-3 w-3" />
                Retry
              </button>
            </div>
          )}

          {/* Audit Events Table (md+) & Stacked Cards (< md) */}
          <div className="surface-card rounded-xl overflow-hidden">
            {loadingAudit && events.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500">Loading audit events…</div>
            ) : events.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500 dark:text-slate-400 space-y-2.5">
                <div>
                  {hasAnyFilter
                    ? 'No audit events match the current filter.'
                    : 'No audit events recorded yet.'}
                </div>
                {hasAnyFilter && (
                  <button
                    type="button"
                    onClick={handleClearFilters}
                    className="rounded-lg border border-hairline px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    Clear filters
                  </button>
                )}
              </div>
            ) : (
              <>
                {/* Mobile Cards (< md) */}
                <div className="divide-y divide-slate-200/60 dark:divide-slate-800/70 md:hidden">
                  {events.map((ev, i) => (
                    <div key={`${ev.id ?? ev.timestamp}-m-${i}`} className="p-3.5 space-y-1.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] font-medium">
                          {ev.kind}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {formatTimestamp(ev.timestamp)}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]">
                        {ev.sandbox_id && (
                          <Link
                            to={`/sandboxes/${encodeURIComponent(ev.sandbox_id)}`}
                            className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium"
                          >
                            sbx:{ev.sandbox_id}
                          </Link>
                        )}
                        {ev.node_id && (
                          <Link
                            to="/nodes"
                            className="text-sky-700 dark:text-sky-400 hover:underline font-medium"
                          >
                            node:{ev.node_id}
                          </Link>
                        )}
                      </div>
                      <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">
                        {ev.detail}
                      </div>
                    </div>
                  ))}
                </div>

                {/* Desktop / Tablet Table (md+) */}
                <div className="hidden md:block overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-600 dark:text-slate-400">
                        <th className="py-2.5 pl-4 pr-3 font-medium">Timestamp</th>
                        <th className="py-2.5 pr-3 font-medium">Kind</th>
                        <th className="py-2.5 pr-3 font-medium">Controller</th>
                        <th className="py-2.5 pr-3 font-medium">Sandbox</th>
                        <th className="py-2.5 pr-3 font-medium">Node</th>
                        <th className="py-2.5 pr-4 font-medium">Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                      {events.map((ev, i) => (
                        <tr
                          key={`${ev.id ?? ev.timestamp}-${i}`}
                          className="hover:bg-slate-50 dark:hover:bg-slate-800/30"
                        >
                          <td className="py-2 pl-4 pr-3 font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {formatTimestamp(ev.timestamp)}
                          </td>
                          <td className="py-2 pr-3 whitespace-nowrap">
                            <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[11px]">
                              {ev.kind}
                            </span>
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                            {ev.controller ?? '—'}
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] whitespace-nowrap">
                            {ev.sandbox_id ? (
                              <Link
                                to={`/sandboxes/${encodeURIComponent(ev.sandbox_id)}`}
                                className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium"
                              >
                                {ev.sandbox_id}
                              </Link>
                            ) : (
                              <span className="text-slate-400">—</span>
                            )}
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] whitespace-nowrap">
                            {ev.node_id ? (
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
                          <td className="py-2 pr-4 font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">
                            {ev.detail}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}

            {hasMore && events.length > 0 && (
              <div className="border-t border-hairline p-3 text-center">
                <button
                  type="button"
                  disabled={loadingMore}
                  onClick={() => void loadOlderAudit()}
                  className="rounded-lg border border-hairline px-4 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
                >
                  {loadingMore ? 'Loading older events…' : 'Load older events'}
                </button>
              </div>
            )}
          </div>
        </div>
      ) : !bootstrap?.metrics_enabled ? (
        <div className="surface-card rounded-xl p-8 text-center text-xs text-slate-500">
          Prometheus metrics exposition is disabled (<code>--metrics-enabled=false</code>).
        </div>
      ) : (
        <div className="space-y-3">
          {promError && (
            <div
              role="alert"
              className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-300 flex flex-wrap items-center justify-between gap-3"
            >
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{promError}</span>
              </div>
              <button
                type="button"
                onClick={() => void manualScrape()}
                className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1 font-medium text-white hover:bg-rose-500 cursor-pointer"
              >
                <RefreshCw className="h-3 w-3" />
                Retry scrape
              </button>
            </div>
          )}

          <div className="surface-card rounded-xl p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="relative flex-1 min-w-[200px] max-w-md">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                aria-label="Search Prometheus metrics"
                value={promSearch}
                onChange={(e) => setPromSearch(e.target.value)}
                placeholder="Search metric name, help, or labels…"
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] pl-8 pr-3 py-1.5 font-mono text-xs"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex rounded-lg border border-hairline p-0.5">
                <button
                  type="button"
                  onClick={() => setPromViewMode('grouped')}
                  className={`rounded px-2.5 py-1 cursor-pointer ${
                    promViewMode === 'grouped'
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-medium'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Grouped
                </button>
                <button
                  type="button"
                  onClick={() => setPromViewMode('raw')}
                  className={`rounded px-2.5 py-1 cursor-pointer ${
                    promViewMode === 'raw'
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-medium'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  Raw Text
                </button>
              </div>
              <button
                type="button"
                onClick={() => void manualScrape()}
                className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2.5 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loadingProm ? 'animate-spin' : ''}`} />
                Scrape
              </button>
              <CopyButton value={rawProm} label="Copy" />
              <button
                type="button"
                onClick={downloadProm}
                className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2.5 py-1.5 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <Download className="h-3.5 w-3.5" />
                .prom
              </button>
            </div>
          </div>

          {promViewMode === 'raw' ? (
            <pre className="surface-card rounded-xl p-4 font-mono text-[11px] leading-relaxed overflow-x-auto max-h-[70vh]">
              {rawProm || '# No metrics recorded yet'}
            </pre>
          ) : loadingProm && families.length === 0 ? (
            <div className="surface-card rounded-xl p-8 text-center text-xs text-slate-500">
              Scraping /metrics…
            </div>
          ) : filteredFamilies.length === 0 ? (
            <div className="surface-card rounded-xl p-8 text-center text-xs text-slate-500 space-y-2">
              <div>No Prometheus metric families match &ldquo;{promSearch}&rdquo;.</div>
              {promSearch && (
                <button
                  type="button"
                  onClick={() => setPromSearch('')}
                  className="rounded-lg border border-hairline px-3 py-1 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Clear search
                </button>
              )}
            </div>
          ) : (
            <div className="space-y-2">
              {filteredFamilies.map((fam: PromMetricFamily) => {
                const isOpen = expandedFam[fam.name] ?? filteredFamilies.length <= 8;
                return (
                  <div key={fam.name} className="surface-card rounded-xl overflow-hidden">
                    <button
                      type="button"
                      aria-expanded={isOpen}
                      onClick={() => setExpandedFam((p) => ({ ...p, [fam.name]: !isOpen }))}
                      className="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/30 cursor-pointer"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {isOpen ? (
                          <ChevronDown className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                        )}
                        <span className="font-mono text-xs font-semibold truncate">{fam.name}</span>
                        <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-400 uppercase shrink-0">
                          {fam.type}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                        {fam.samples.length} series
                      </span>
                    </button>
                    {isOpen && (
                      <div className="border-t border-hairline bg-slate-50/60 dark:bg-[#0e1219] px-4 py-2.5 space-y-2">
                        {fam.help && (
                          <div className="text-[11px] text-slate-600 dark:text-slate-400">
                            {fam.help}
                          </div>
                        )}
                        <div className="space-y-1 font-mono text-[11px] max-h-60 overflow-y-auto">
                          {fam.samples.map((s, idx) => (
                            <div
                              key={idx}
                              className="flex items-center justify-between gap-4 border-b border-slate-200/40 dark:border-slate-800/50 py-1 last:border-0"
                            >
                              <span className="truncate text-slate-700 dark:text-slate-300">
                                {s.name}
                                {Object.keys(s.labels).length > 0 && (
                                  <span className="text-slate-500 dark:text-slate-400">
                                    {'{'}
                                    {Object.entries(s.labels)
                                      .map(([k, v]) => `${k}="${v}"`)
                                      .join(', ')}
                                    {'}'}
                                  </span>
                                )}
                              </span>
                              <span className="font-semibold text-emerald-700 dark:text-emerald-400 shrink-0">
                                {s.value}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
