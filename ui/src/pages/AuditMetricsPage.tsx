import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, ChevronDown, ChevronRight, Download, ExternalLink, FileText, Filter, Link2, RefreshCw } from 'lucide-react';
import { api, isAbortError } from '../api/client';
import { parsePrometheusText, type PromMetricFamily } from '../api/prometheus';
import type { AuditEventView } from '../api/types';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { useObservability } from '../state/observability';
import { usePolledData } from '../hooks/usePolled';
import { useToast } from '../state/toast';
import { CopyButton } from '../components/CopyButton';
import { Btn, Card, EmptyState, ErrorBanner, Input, ModeToggle, PageHeader, SearchInput, Tabs } from '../components/ui';
import { triggerBrowserDownload } from '../utils/fileOps';
import { formatTimestamp } from '../utils/format';
import { mergeAuditPages } from '../utils/uiHelpers';

const KNOWN_AUDIT_KINDS = [
  'auth.oidc.login', 'auth.oidc.denied', 'auth.oidc.logout', 'auth.denied',
  'sandbox.create', 'sandbox.warm_claim', 'sandbox.running', 'sandbox.update', 'sandbox.fork', 'sandbox.shutdown', 'sandbox.migrate', 'sandbox.pty_ticket',
  'session.create', 'session.close', 'service.start', 'service.stop',
  'image.pull', 'image.delete', 'snapshot.create', 'snapshot.restore', 'snapshot.delete',
  'profile.upsert', 'profile.delete', 'type.upsert', 'type.delete',
  'node.register', 'node.drain', 'node.uncordon', 'mcp.tool_call',
  'keychain.set', 'keychain.get', 'keychain.get_many', 'keychain.delete',
];

const EMPTY_FILTER = { kind: '', actor: '', sandboxId: '', nodeId: '' };

export function AuditMetricsPage() {
  const { bootstrap } = useAuth();
  const { t } = useI18n();
  const { safeGrafanaUrl, setSettingsOpen } = useObservability();
  const { pushError } = useToast();

  const [tab, setTab] = useState<'audit' | 'metrics'>('audit');
  const [draft, setDraft] = useState(EMPTY_FILTER);
  const [applied, setApplied] = useState(EMPTY_FILTER);
  const [olderEvents, setOlderEvents] = useState<AuditEventView[]>([]);
  const [olderHasMore, setOlderHasMore] = useState<boolean | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const loadOlderAbortRef = useRef<AbortController | null>(null);
  const filterGenRef = useRef(0);

  const [promSearch, setPromSearch] = useState('');
  const [promViewMode, setPromViewMode] = useState<'grouped' | 'raw'>('grouped');
  const [expandedFam, setExpandedFam] = useState<Record<string, boolean>>({});
  const [promLoaded, setPromLoaded] = useState(false);

  const auditPolled = usePolledData(
    (signal) => api.listAudit({
      limit: 100,
      kind: applied.kind || undefined,
      actor: applied.actor || undefined,
      sandbox_id: applied.sandboxId || undefined,
      node_id: applied.nodeId || undefined,
    }, signal),
    {
      initial: { events: [] as AuditEventView[], has_more: false },
      enabled: tab === 'audit',
      deps: [applied],
      errorTitle: 'Failed to load audit events',
      dedupeKey: 'audit-load-error',
    },
  );

  const promPolled = usePolledData(
    (signal) => api.prometheusText(signal),
    {
      initial: '',
      enabled: tab === 'metrics' && Boolean(bootstrap?.metrics_enabled),
      deps: [bootstrap?.metrics_enabled],
      trackUpdated: false,
      errorTitle: 'Failed to scrape /metrics',
      dedupeKey: 'metrics-scrape-error',
      onSuccess: () => setPromLoaded(true),
    },
  );

  useEffect(() => {
    filterGenRef.current += 1;
    loadOlderAbortRef.current?.abort();
    loadOlderAbortRef.current = null;
    setOlderEvents([]);
    setOlderHasMore(null);
    setLoadingMore(false);
    return () => {
      loadOlderAbortRef.current?.abort();
      loadOlderAbortRef.current = null;
    };
  }, [applied]);

  const events = useMemo(() => mergeAuditPages(auditPolled.data.events, olderEvents), [auditPolled.data.events, olderEvents]);
  const hasMore = olderHasMore !== null ? olderHasMore : auditPolled.data.has_more;
  const auditKindOptions = useMemo(() => {
    const set = new Set<string>(KNOWN_AUDIT_KINDS);
    for (const ev of events) {
      if (ev.kind) set.add(ev.kind);
    }
    return Array.from(set).sort();
  }, [events]);
  const rawProm = promPolled.data;
  const families = useMemo(() => parsePrometheusText(rawProm), [rawProm]);
  const filteredFamilies = useMemo(() => {
    const q = promSearch.trim().toLowerCase();
    return q ? families.filter((f) => f.name.toLowerCase().includes(q) || f.help.toLowerCase().includes(q) || f.samples.some((s) => s.rawLine.toLowerCase().includes(q))) : families;
  }, [families, promSearch]);

  const hasAnyFilter = Boolean(draft.kind.trim() || draft.actor.trim() || draft.sandboxId.trim() || draft.nodeId.trim() || applied.kind || applied.actor || applied.sandboxId || applied.nodeId);

  const handleApply = (e: React.FormEvent) => {
    e.preventDefault();
    setApplied({ kind: draft.kind.trim(), actor: draft.actor.trim(), sandboxId: draft.sandboxId.trim(), nodeId: draft.nodeId.trim() });
    auditPolled.reload();
  };
  const handleClear = () => { setDraft(EMPTY_FILTER); setApplied(EMPTY_FILTER); auditPolled.reload(); };

  const loadOlder = async () => {
    if (events.length === 0 || loadingMore) return;
    loadOlderAbortRef.current?.abort();
    const ac = (loadOlderAbortRef.current = new AbortController());
    const gen = filterGenRef.current;
    setLoadingMore(true);
    try {
      const res = await api.listAudit({
        limit: 100, kind: applied.kind || undefined, actor: applied.actor || undefined, sandbox_id: applied.sandboxId || undefined,
        node_id: applied.nodeId || undefined, before_ts: events[events.length - 1].timestamp,
      }, ac.signal);
      if (ac.signal.aborted || gen !== filterGenRef.current) return;
      setOlderEvents((prev) => mergeAuditPages(prev, res.events));
      setOlderHasMore(res.has_more);
    } catch (err) {
      if (!ac.signal.aborted && !isAbortError(err) && gen === filterGenRef.current) {
        pushError('Failed to load older events', err);
      }
    } finally {
      if (loadOlderAbortRef.current === ac) {
        loadOlderAbortRef.current = null;
        if (gen === filterGenRef.current) setLoadingMore(false);
      }
    }
  };

  const downloadProm = () => {
    triggerBrowserDownload(new Blob([rawProm], { type: 'text/plain;charset=utf-8' }), `rsandboxd-metrics-${Date.now()}.prom`);
  };

  return (
    <div className="space-y-4">
      <PageHeader
        left={
          <Tabs value={tab} onChange={setTab} ariaLabel="Audit and metrics views" tabs={[
            { id: 'audit', label: 'Audit Log', icon: <FileText className="h-3.5 w-3.5" /> },
            { id: 'metrics', label: `Prometheus /metrics${promLoaded ? ` (${families.length})` : ''}`, icon: <Activity className="h-3.5 w-3.5" /> },
          ]} />
        }
        right={safeGrafanaUrl ? (
          <a href={safeGrafanaUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-500/20">
            <ExternalLink className="h-3.5 w-3.5" /> {t('obs.openGrafana')}
          </a>
        ) : (
          <Btn onClick={() => setSettingsOpen(true)}><Link2 className="h-3.5 w-3.5" /> {t('topbar.obsSettings')}</Btn>
        )}
      />

      {tab === 'audit' ? (
        <div className="space-y-3">
          <form onSubmit={handleApply} className="surface-card rounded-xl p-3 flex flex-wrap items-center gap-2 text-xs">
            <Filter className="h-3.5 w-3.5 text-slate-400 hidden sm:block shrink-0" />
            <Input
              mono
              list="audit-kinds"
              aria-label="Filter by audit event kind"
              value={draft.kind}
              onChange={(e) => setDraft((d) => ({ ...d, kind: e.target.value }))}
              placeholder="All event kinds…"
              className="w-full sm:!w-48"
            />
            <datalist id="audit-kinds">
              {auditKindOptions.map((k) => <option key={k} value={k} />)}
            </datalist>
            <Input mono aria-label="Filter by actor" value={draft.actor} onChange={(e) => setDraft((d) => ({ ...d, actor: e.target.value }))} placeholder={t('audit.filterActor')} className="w-full sm:!w-48" />
            <Input mono aria-label="Filter by sandbox ID" value={draft.sandboxId} onChange={(e) => setDraft((d) => ({ ...d, sandboxId: e.target.value }))} placeholder="Filter sandbox_id…" className="w-full sm:!w-48" />
            <Input mono aria-label="Filter by node ID" value={draft.nodeId} onChange={(e) => setDraft((d) => ({ ...d, nodeId: e.target.value }))} placeholder="Filter node_id…" className="w-full sm:!w-40" />
            <div className="flex items-center gap-2">
              <Btn type="submit" variant="primary">Apply</Btn>
              {hasAnyFilter && <Btn onClick={handleClear}>Clear</Btn>}
            </div>
          </form>

          {auditPolled.error && <ErrorBanner message={auditPolled.error} onRetry={auditPolled.reload} />}

          <Card className="overflow-hidden">
            {auditPolled.loading && events.length === 0 ? (
              <EmptyState description="Loading audit events…" />
            ) : events.length === 0 ? (
              <EmptyState className="p-10" description={hasAnyFilter ? 'No audit events match the current filter.' : 'No audit events recorded yet.'} action={hasAnyFilter ? <Btn onClick={handleClear}>Clear filters</Btn> : undefined} />
            ) : (
              <>
                <div className="divide-y divide-slate-200/60 dark:divide-slate-800/70 md:hidden">
                  {events.map((ev, i) => (
                    <div key={`${ev.id ?? ev.timestamp}-m-${i}`} className="p-3.5 space-y-1.5 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] font-medium">{ev.kind}</span>
                        <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{formatTimestamp(ev.timestamp)}</span>
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px]">
                        {ev.actor && <span className="text-indigo-700 dark:text-indigo-300 font-medium">{ev.actor}</span>}
                        {ev.sandbox_id && <Link to={`/sandboxes/${encodeURIComponent(ev.sandbox_id)}`} className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium">sbx:{ev.sandbox_id}</Link>}
                        {ev.node_id && <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline font-medium">node:{ev.node_id}</Link>}
                      </div>
                      <div className="font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">{ev.detail}</div>
                    </div>
                  ))}
                </div>

                <div className="hidden md:block overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-600 dark:text-slate-400">
                        <th className="py-2.5 pl-4 pr-3 font-medium">Timestamp</th><th className="py-2.5 pr-3 font-medium">Kind</th>
                        <th className="py-2.5 pr-3 font-medium">{t('audit.actor')}</th>
                        <th className="py-2.5 pr-3 font-medium">Controller</th><th className="py-2.5 pr-3 font-medium">Sandbox</th>
                        <th className="py-2.5 pr-3 font-medium">Node</th><th className="py-2.5 pr-4 font-medium">Detail</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                      {events.map((ev, i) => (
                        <tr key={`${ev.id ?? ev.timestamp}-${i}`} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                          <td className="py-2 pl-4 pr-3 font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">{formatTimestamp(ev.timestamp)}</td>
                          <td className="py-2 pr-3 whitespace-nowrap"><span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[11px]">{ev.kind}</span></td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-indigo-700 dark:text-indigo-300 whitespace-nowrap">{ev.actor ?? <span className="text-slate-400">—</span>}</td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">{ev.controller ?? '—'}</td>
                          <td className="py-2 pr-3 font-mono text-[11px] whitespace-nowrap">
                            {ev.sandbox_id ? <Link to={`/sandboxes/${encodeURIComponent(ev.sandbox_id)}`} className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium">{ev.sandbox_id}</Link> : <span className="text-slate-400">—</span>}
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] whitespace-nowrap">
                            {ev.node_id ? <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline font-medium">{ev.node_id}</Link> : <span className="text-slate-400">—</span>}
                          </td>
                          <td className="py-2 pr-4 font-mono text-[11px] text-slate-700 dark:text-slate-300 break-all">{ev.detail}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}

            {hasMore && events.length > 0 && (
              <div className="border-t border-hairline p-3 text-center">
                <Btn disabled={loadingMore} onClick={() => void loadOlder()}>{loadingMore ? 'Loading older events…' : 'Load older events'}</Btn>
              </div>
            )}
          </Card>
        </div>
      ) : !bootstrap?.metrics_enabled ? (
        <Card><EmptyState description={<>Prometheus metrics exposition is disabled (<code>--metrics-enabled=false</code>).</>} /></Card>
      ) : (
        <div className="space-y-3">
          {promPolled.error && <ErrorBanner message={promPolled.error} onRetry={promPolled.reload} retryLabel="Retry scrape" />}

          <Card className="p-3 flex flex-wrap items-center justify-between gap-2 text-xs">
            <SearchInput mono value={promSearch} onChange={setPromSearch} placeholder="Search metric name, help, or labels…" ariaLabel="Search Prometheus metrics" className="flex-1 min-w-[200px] max-w-md" />
            <div className="flex flex-wrap items-center gap-2">
              <ModeToggle value={promViewMode} onChange={setPromViewMode} options={[{ value: 'grouped', label: 'Grouped' }, { value: 'raw', label: 'Raw Text' }]} />
              <Btn onClick={promPolled.reload}><RefreshCw className={`h-3.5 w-3.5 ${promPolled.loading ? 'animate-spin' : ''}`} /> Scrape</Btn>
              <CopyButton value={rawProm} label="Copy" />
              <Btn onClick={downloadProm}><Download className="h-3.5 w-3.5" /> .prom</Btn>
            </div>
          </Card>

          {promViewMode === 'raw' ? (
            <pre className="surface-card rounded-xl p-4 font-mono text-[11px] leading-relaxed overflow-x-auto max-h-[70vh]">{rawProm || '# No metrics recorded yet'}</pre>
          ) : promPolled.loading && families.length === 0 ? (
            <Card><EmptyState description="Scraping /metrics…" /></Card>
          ) : filteredFamilies.length === 0 ? (
            <Card><EmptyState description={`No Prometheus metric families match "${promSearch}".`} action={promSearch ? <Btn onClick={() => setPromSearch('')}>Clear search</Btn> : undefined} /></Card>
          ) : (
            <div className="space-y-2">
              {filteredFamilies.map((fam: PromMetricFamily) => {
                const isOpen = expandedFam[fam.name] ?? filteredFamilies.length <= 8;
                return (
                  <Card key={fam.name} className="overflow-hidden">
                    <button type="button" aria-expanded={isOpen} onClick={() => setExpandedFam((p) => ({ ...p, [fam.name]: !isOpen }))} className="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left hover:bg-slate-50 dark:hover:bg-slate-800/30 cursor-pointer">
                      <div className="flex items-center gap-2 min-w-0">
                        {isOpen ? <ChevronDown className="h-3.5 w-3.5 text-slate-400 shrink-0" /> : <ChevronRight className="h-3.5 w-3.5 text-slate-400 shrink-0" />}
                        <span className="font-mono text-xs font-semibold truncate">{fam.name}</span>
                        <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-400 uppercase shrink-0">{fam.type}</span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 shrink-0">{fam.samples.length} series</span>
                    </button>
                    {isOpen && (
                      <div className="border-t border-hairline bg-slate-50/60 dark:bg-[#0e1219] px-4 py-2.5 space-y-2">
                        {fam.help && <div className="text-[11px] text-slate-600 dark:text-slate-400">{fam.help}</div>}
                        <div className="space-y-1 font-mono text-[11px] max-h-60 overflow-y-auto">
                          {fam.samples.map((s, idx) => (
                            <div key={idx} className="flex items-center justify-between gap-4 border-b border-slate-200/40 dark:border-slate-800/50 py-1 last:border-0">
                              <span className="truncate text-slate-700 dark:text-slate-300">
                                {s.name}
                                {Object.keys(s.labels).length > 0 && <span className="text-slate-500 dark:text-slate-400">{'{'}{Object.entries(s.labels).map(([k, v]) => `${k}="${v}"`).join(', ')}{'}'}</span>}
                              </span>
                              <span className="font-semibold text-emerald-700 dark:text-emerald-400 shrink-0">{s.value}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </Card>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
