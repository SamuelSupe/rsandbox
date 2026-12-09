import React, { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowDown, ArrowRightLeft, ArrowUp, ArrowUpDown, Box, ChevronLeft, ChevronRight,
  GitFork, Lock, Pause, Play, Plus, Save, Sparkles, Square, Trash2,
} from 'lucide-react';
import { api } from '../api/client';
import type { NodeRecord, SandboxInstance, SandboxProfile, SandboxState, SandboxType, VolumeMountRequest } from '../api/types';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { usePolledData } from '../hooks/usePolled';
import { useToast } from '../state/toast';
import { SandboxStateBadge } from '../components/StatusBadge';
import { SlideOver, ConfirmModal } from '../components/SlideOver';
import { CopyButton } from '../components/CopyButton';
import { ForkSandboxModal } from '../components/ForkSandboxModal';
import { MountsEditor, cleanVolumeMounts } from '../components/MountsEditor';
import { Btn, Card, CheckBox, EmptyState, ErrorBanner, Field, Input, ModeToggle, PageHeader, SearchInput, Select, Textarea } from '../components/ui';
import { formatRelativeTime } from '../utils/format';
import { parseKvLines } from '../utils/kv';

const STATE_GROUPS: { key: string; label: string; states: SandboxState[] | null }[] = [
  { key: 'all', label: 'All', states: null },
  { key: 'active', label: 'Running / Active', states: ['running', 'provisioning', 'migrating'] },
  { key: 'warm', label: 'Warm Pool', states: ['warm_pooled'] },
  { key: 'sleeping', label: 'Hibernated / Stopped', states: ['hibernated', 'hibernating', 'stopped', 'stopping', 'created'] },
  { key: 'issues', label: 'Failed', states: ['failed'] },
  { key: 'terminated', label: 'Terminated', states: ['terminated', 'terminating'] },
];
const STATE_TO_GROUP = new Map<SandboxState, string>(STATE_GROUPS.flatMap((g) => (g.states ?? []).map((st) => [st, g.key] as const)));
const WAKEABLE = new Set<SandboxState>(['created', 'hibernated', 'stopped', 'failed']);

type SortKey = 'name' | 'state' | 'profile' | 'last_active_at' | 'created_at';
const INIT_CREATE = {
  mode: 'profile' as 'profile' | 'type', profile: '', type: '', name: '', idemKey: '',
  idleTtl: '', autoStart: true, requireLinux: false, env: '', selector: '', mounts: [] as VolumeMountRequest[],
};

export function SandboxesPage() {
  const navigate = useNavigate();
  const { isAdmin } = useAuth();
  const { t } = useI18n();
  const { pushError, pushSuccess } = useToast();

  const { data, loading, error: loadError, reload } = usePolledData(
    async (sig) => {
      const [sandboxes, profiles, types, nodes] = await Promise.all([
        api.listSandboxes(sig),
        api.listProfiles(sig).catch(() => [] as SandboxProfile[]),
        api.listTypes(sig).catch(() => [] as SandboxType[]),
        api.listNodes(sig).catch(() => [] as NodeRecord[]),
      ]);
      return { sandboxes, profiles, types, nodes };
    },
    { initial: { sandboxes: [] as SandboxInstance[], profiles: [] as SandboxProfile[], types: [] as SandboxType[], nodes: [] as NodeRecord[] }, errorTitle: 'Failed to load sandboxes', dedupeKey: 'sandboxes-load-error' },
  );
  const { sandboxes, profiles, types, nodes } = data;

  const [stateGroup, setStateGroup] = useState('all');
  const [profileFilter, setProfileFilter] = useState('');
  const [search, setSearch] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('last_active_at');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkDestroyOpen, setBulkDestroyOpen] = useState(false);
  const [cleanDeadOpen, setCleanDeadOpen] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [cf, setCf] = useState(INIT_CREATE);
  const [creating, setCreating] = useState(false);

  const [busyId, setBusyId] = useState<string | null>(null);
  const [destroyTarget, setDestroyTarget] = useState<SandboxInstance | null>(null);
  const [keepRemote, setKeepRemote] = useState(false);
  const [migrateTarget, setMigrateTarget] = useState<SandboxInstance | null>(null);
  const [migrateNode, setMigrateNode] = useState('');
  const [forkTarget, setForkTarget] = useState<SandboxInstance | null>(null);

  const filtered = useMemo(() => {
    const grp = STATE_GROUPS.find((g) => g.key === stateGroup);
    const q = search.trim().toLowerCase();
    const list = sandboxes.filter((s) => {
      if (grp?.states && !grp.states.includes(s.state)) return false;
      if (profileFilter && s.profile !== profileFilter) return false;
      if (q && ![s.id, s.name ?? '', s.profile, s.sandbox_type ?? '', s.assigned_node ?? ''].some((v) => v.toLowerCase().includes(q))) return false;
      return true;
    });
    const dir = sortDir === 'asc' ? 1 : -1;
    return list.sort((a, b) => {
      if (sortKey === 'name') return (a.name ?? a.id).localeCompare(b.name ?? b.id) * dir;
      if (sortKey === 'state') return a.state.localeCompare(b.state) * dir;
      if (sortKey === 'profile') return a.profile.localeCompare(b.profile) * dir;
      if (sortKey === 'created_at') return (Date.parse(a.created_at) - Date.parse(b.created_at)) * dir;
      return (Date.parse(a.last_active_at) - Date.parse(b.last_active_at)) * dir;
    });
  }, [sandboxes, stateGroup, profileFilter, search, sortKey, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const paged = useMemo(() => filtered.slice((safePage - 1) * pageSize, safePage * pageSize), [filtered, safePage, pageSize]);

  useEffect(() => { setPage(1); }, [stateGroup, profileFilter, search, pageSize]);
  useEffect(() => {
    const existing = new Set(sandboxes.map((s) => s.id));
    setSelectedIds((prev) => {
      const next = new Set([...prev].filter((id) => existing.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [sandboxes]);

  const groupCounts = useMemo(() => {
    const counts: Record<string, number> = { all: sandboxes.length };
    for (const g of STATE_GROUPS) if (g.states) counts[g.key] = 0;
    for (const s of sandboxes) { const g = STATE_TO_GROUP.get(s.state); if (g) counts[g] += 1; }
    return counts;
  }, [sandboxes]);

  const deadSandboxes = useMemo(() => sandboxes.filter((s) => s.state === 'terminated' || s.state === 'failed'), [sandboxes]);
  const allOnPageSelected = paged.length > 0 && paged.every((s) => selectedIds.has(s.id));

  const toggleSort = (key: SortKey) => {
    if (sortKey === key) setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    else { setSortKey(key); setSortDir(key === 'name' || key === 'profile' || key === 'state' ? 'asc' : 'desc'); }
  };
  const toggleSelect = (id: string) => setSelectedIds((p) => { const n = new Set(p); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const toggleSelectPage = () => setSelectedIds((p) => {
    const n = new Set(p);
    paged.forEach((s) => (allOnPageSelected ? n.delete(s.id) : n.add(s.id)));
    return n;
  });

  const runBulk = async (ids: string[], label: string, fn: (id: string) => Promise<unknown>) => {
    if (ids.length === 0) return;
    setBulkBusy(true);
    let ok = 0, failed = 0, cursor = 0;
    const worker = async () => {
      while (cursor < ids.length) {
        try { await fn(ids[cursor++]); ok++; } catch { failed++; }
      }
    };
    await Promise.all(Array.from({ length: Math.min(6, ids.length) }, worker));
    setBulkBusy(false); setSelectedIds(new Set());
    if (failed === 0) pushSuccess(label, `Completed on ${ok} sandbox(es).`);
    else pushError(`${label} partially failed`, `${ok} succeeded, ${failed} failed.`);
    reload();
  };

  const runAction = async (id: string, label: string, fn: () => Promise<unknown>) => {
    setBusyId(id);
    try { await fn(); pushSuccess(label, id); reload(); }
    catch (err) { pushError(`${label} failed`, err); }
    finally { setBusyId(null); }
  };

  const openCreate = () => {
    setCf({ ...INIT_CREATE, mode: profiles.length > 0 ? 'profile' : types.length > 0 ? 'type' : 'profile', profile: profiles[0]?.name ?? '', type: types[0]?.name ?? '' });
    setCreateOpen(true);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const mounts = cleanVolumeMounts(cf.mounts);
      const created = await api.createSandbox({
        ...(cf.mode === 'type' ? { sandbox_type: cf.type } : { profile: cf.profile }),
        ...(cf.name.trim() ? { name: cf.name.trim() } : {}),
        ...(cf.idleTtl.trim() ? { idle_ttl_secs: Number(cf.idleTtl) } : {}),
        ...(mounts.length > 0 ? { mounts } : {}),
        auto_start: cf.autoStart, require_linux_exec: cf.requireLinux,
        env: parseKvLines(cf.env), node_selector: parseKvLines(cf.selector),
      }, cf.idemKey.trim() || undefined);
      pushSuccess('Sandbox created', `${created.name ?? created.id} (${created.state})`);
      setCreateOpen(false);
      navigate(`/sandboxes/${encodeURIComponent(created.id)}`);
    } catch (err) { pushError('Create sandbox failed', err); }
    finally { setCreating(false); }
  };

  const hasActiveFilters = stateGroup !== 'all' || Boolean(profileFilter) || Boolean(search.trim());
  const clearFilters = () => { setStateGroup('all'); setProfileFilter(''); setSearch(''); };
  const readyNodes = nodes.filter((n) => n.state === 'ready');

  const sortTh = (key: SortKey, label: string) => (
    <th className="py-2.5 pr-3 font-medium" aria-sort={sortKey === key ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button type="button" onClick={() => toggleSort(key)} className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer">
        {label}
        {sortKey !== key ? <ArrowUpDown className="h-3 w-3 opacity-40" /> : sortDir === 'asc' ? <ArrowUp className="h-3 w-3 text-emerald-500" /> : <ArrowDown className="h-3 w-3 text-emerald-500" />}
      </button>
    </th>
  );

  return (
    <div className="space-y-4">
      <PageHeader
        left={
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by state">
            {STATE_GROUPS.map((g) => (
              <button key={g.key} type="button" aria-pressed={stateGroup === g.key} onClick={() => setStateGroup(g.key)}
                className={`rounded-lg border px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${stateGroup === g.key ? 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300' : 'border-hairline bg-white dark:bg-[#12161f] text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60'}`}
              >
                {g.label} <span className="font-mono text-[10px] opacity-75 ml-0.5">{groupCounts[g.key] ?? 0}</span>
              </button>
            ))}
          </div>
        }
        right={isAdmin ? (
          <>
            {deadSandboxes.length > 0 && (
              <Btn variant="dangerSoft" disabled={bulkBusy} onClick={() => setCleanDeadOpen(true)}>
                <Sparkles className="h-3.5 w-3.5" /> {t('sandboxes.cleanDead')} ({deadSandboxes.length})
              </Btn>
            )}
            <Btn variant="primary" size="md" onClick={openCreate}><Plus className="h-3.5 w-3.5" /> Create Sandbox</Btn>
          </>
        ) : undefined}
      />

      {isAdmin && selectedIds.size > 0 && (
        <Card className="border-emerald-500/35 bg-emerald-500/8 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2">
            <span className="font-semibold text-emerald-700 dark:text-emerald-300">{t('sandboxes.selected', { count: selectedIds.size })}</span>
            <button type="button" onClick={() => setSelectedIds(new Set())} className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 underline cursor-pointer">Clear</button>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Btn size="xs" disabled={bulkBusy} className="border border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300 hover:bg-indigo-500/20" onClick={() => void runBulk([...selectedIds], 'Bulk Hibernate', (id) => api.shutdownSandbox(id, { mode: 'hibernate' }))}><Pause className="h-3.5 w-3.5" /> {t('sandboxes.bulkHibernate')}</Btn>
            <Btn size="xs" variant="amber" disabled={bulkBusy} onClick={() => void runBulk([...selectedIds], 'Bulk Stop', (id) => api.shutdownSandbox(id, { mode: 'stop' }))}><Square className="h-3.5 w-3.5" /> {t('sandboxes.bulkStop')}</Btn>
            <Btn size="xs" variant="danger" disabled={bulkBusy} onClick={() => setBulkDestroyOpen(true)}><Trash2 className="h-3.5 w-3.5" /> {t('sandboxes.bulkDestroy')}</Btn>
          </div>
        </Card>
      )}

      <div className="flex flex-wrap items-center gap-2.5 text-xs">
        <SearchInput value={search} onChange={setSearch} placeholder="Search ID, name, profile, node…" ariaLabel="Search sandboxes by ID, name, profile, or node" className="flex-1 min-w-[200px] sm:max-w-sm" />
        <Select mono aria-label="Filter sandboxes by profile" value={profileFilter} onChange={(e) => setProfileFilter(e.target.value)} className="w-full sm:!w-auto bg-white dark:bg-[#12161f]">
          <option value="">All Profiles</option>
          {profiles.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
        </Select>
        {hasActiveFilters && <Btn onClick={clearFilters}>Clear filters</Btn>}
      </div>

      {loadError && <ErrorBanner message={loadError} onRetry={reload} />}

      <Card className="overflow-hidden">
        {loading && sandboxes.length === 0 ? (
          <EmptyState description="Loading sandboxes…" />
        ) : sandboxes.length === 0 ? (
          <EmptyState
            className="p-10" icon={<Box className="h-8 w-8" />} title="No sandboxes created yet"
            description="Launch an isolated sandbox from any configured Profile or MCP SandboxType to run commands, edit workspace files, query SQLite, and manage secrets."
            action={isAdmin ? (profiles.length === 0 && types.length === 0
              ? <Link to="/profiles" className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500">Create a Profile first</Link>
              : <Btn variant="primary" size="md" onClick={openCreate}><Plus className="h-3.5 w-3.5" /> Create your first sandbox</Btn>) : undefined}
          />
        ) : filtered.length === 0 ? (
          <EmptyState className="p-10" icon={<Box className="h-7 w-7" />} description="No sandboxes match the current filters." action={<Btn onClick={clearFilters}>Clear filters</Btn>} />
        ) : (
          <>
            <div className="divide-y divide-slate-200/60 dark:divide-slate-800/70 md:hidden">
              {paged.map((s) => {
                const busy = busyId === s.id, canWake = WAKEABLE.has(s.state), isRunning = s.state === 'running', isTerm = s.state === 'terminated';
                return (
                  <div key={`${s.id}-card`} className="p-3.5 space-y-2.5 text-xs">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <Link to={`/sandboxes/${encodeURIComponent(s.id)}`} className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 hover:underline truncate">{s.name ?? s.id}</Link>
                          {s.encrypted && <Lock className="h-3 w-3 text-indigo-400 shrink-0" />}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">{s.id}</div>
                      </div>
                      <SandboxStateBadge state={s.state} />
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                      <span>profile={s.profile}</span>
                      <span>node={s.assigned_node ? <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline">{s.assigned_node}</Link> : '—'}</span>
                      <span>e{s.lease_epoch}{s.sync_revision != null ? `·r${s.sync_revision}` : ''}</span>
                      <span>{formatRelativeTime(s.last_active_at)}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      <Link to={`/sandboxes/${encodeURIComponent(s.id)}`} className="inline-flex items-center gap-1 rounded-md border border-hairline px-2 py-1 text-[11px] font-medium hover:bg-slate-100 dark:hover:bg-slate-800">Open <ChevronRight className="h-3 w-3" /></Link>
                      {isAdmin && canWake && <Btn size="xs" variant="primary" disabled={busy} onClick={() => void runAction(s.id, 'Sandbox started', () => api.startSandbox(s.id))}><Play className="h-3 w-3" /> Wake</Btn>}
                      {isAdmin && isRunning && (
                        <>
                          <Btn size="xs" disabled={busy} onClick={() => void runAction(s.id, 'Sandbox hibernated', () => api.shutdownSandbox(s.id, { mode: 'hibernate' }))}><Pause className="h-3 w-3 text-indigo-400" /> Hibernate</Btn>
                          <Btn size="xs" disabled={busy} onClick={() => void runAction(s.id, 'Sandbox stopped', () => api.shutdownSandbox(s.id, { mode: 'stop' }))}><Square className="h-3 w-3 text-amber-500" /> Stop</Btn>
                        </>
                      )}
                      {isAdmin && !isTerm && <Btn size="xs" variant="dangerSoft" disabled={busy} className="ml-auto" onClick={() => { setKeepRemote(false); setDestroyTarget(s); }}><Trash2 className="h-3 w-3" /> Destroy</Btn>}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="hidden md:block overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-600 dark:text-slate-400">
                    {isAdmin && <th className="py-2.5 pl-4 pr-2 w-8"><input type="checkbox" checked={allOnPageSelected} onChange={toggleSelectPage} aria-label="Select all sandboxes on this page" className="cursor-pointer" /></th>}
                    {sortTh('name', 'Sandbox')}
                    {sortTh('state', 'State')}
                    {sortTh('profile', 'Profile / Type')}
                    <th className="py-2.5 pr-3 font-medium">Node</th>
                    <th className="py-2.5 pr-3 font-medium">Epoch / Rev</th>
                    {sortTh('last_active_at', 'Last Active')}
                    {isAdmin && <th className="py-2.5 pr-4 font-medium text-right">Actions</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                  {paged.map((s) => {
                    const busy = busyId === s.id, canWake = WAKEABLE.has(s.state), isRunning = s.state === 'running', isTerm = s.state === 'terminated', isSel = selectedIds.has(s.id);
                    const iconActs = [
                      ...(isRunning ? [
                        { title: 'Checkpoint', cls: 'text-sky-600 dark:text-sky-400 hover:bg-sky-500/15', icon: <Save className="h-3.5 w-3.5" />, onClick: () => void runAction(s.id, 'Checkpoint complete', () => api.checkpointSandbox(s.id)) },
                        { title: 'Hibernate', cls: 'text-indigo-600 dark:text-indigo-400 hover:bg-indigo-500/15', icon: <Pause className="h-3.5 w-3.5" />, onClick: () => void runAction(s.id, 'Sandbox hibernated', () => api.shutdownSandbox(s.id, { mode: 'hibernate' })) },
                        { title: 'Stop', cls: 'text-amber-600 dark:text-amber-400 hover:bg-amber-500/15', icon: <Square className="h-3.5 w-3.5" />, onClick: () => void runAction(s.id, 'Sandbox stopped', () => api.shutdownSandbox(s.id, { mode: 'stop' })) },
                        { title: 'Migrate to another node', cls: 'text-cyan-600 dark:text-cyan-400 hover:bg-cyan-500/15', icon: <ArrowRightLeft className="h-3.5 w-3.5" />, onClick: () => { setMigrateNode(''); setMigrateTarget(s); } },
                      ] : []),
                      ...(!isTerm ? [
                        { title: 'Fork sandbox', cls: 'text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15', icon: <GitFork className="h-3.5 w-3.5" />, onClick: () => setForkTarget(s) },
                        { title: 'Destroy sandbox', cls: 'text-slate-400 hover:bg-rose-500/15 hover:text-rose-500', icon: <Trash2 className="h-3.5 w-3.5" />, onClick: () => { setKeepRemote(false); setDestroyTarget(s); } },
                      ] : []),
                    ];
                    return (
                      <tr key={s.id} onClick={() => navigate(`/sandboxes/${encodeURIComponent(s.id)}`)} className={`hover:bg-slate-50 dark:hover:bg-slate-800/30 transition-colors cursor-pointer ${isSel ? 'bg-emerald-500/5' : ''}`}>
                        {isAdmin && <td className="py-2.5 pl-4 pr-2" onClick={(e) => e.stopPropagation()}><input type="checkbox" checked={isSel} onChange={() => toggleSelect(s.id)} aria-label={`Select sandbox ${s.name ?? s.id}`} className="cursor-pointer" /></td>}
                        <td className={`py-2.5 pr-3 ${isAdmin ? '' : 'pl-4'}`}>
                          <div className="flex items-center gap-1.5">
                            <Link to={`/sandboxes/${encodeURIComponent(s.id)}`} onClick={(e) => e.stopPropagation()} className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 hover:underline inline-flex items-center gap-0.5">
                              {s.name ?? s.id}<ChevronRight className="h-3.5 w-3.5 opacity-60" />
                            </Link>
                            {s.encrypted && <span title="Encrypted workspace"><Lock className="h-3 w-3 text-indigo-400" /></span>}
                          </div>
                          <div className="flex items-center gap-1 text-[11px] font-mono text-slate-500 dark:text-slate-400" onClick={(e) => e.stopPropagation()}>
                            <span>{s.id}</span><CopyButton value={s.id} />
                            {s.forked_from && <span title={`Forked from ${s.forked_from}`} className="inline-flex items-center gap-0.5 text-[10px] text-emerald-600 dark:text-emerald-400"><GitFork className="h-2.5 w-2.5" /> fork</span>}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <SandboxStateBadge state={s.state} />
                          {s.last_error && <div className="mt-1 max-w-[200px] truncate text-[10px] text-rose-600 dark:text-rose-400" title={s.last_error}>{s.last_error}</div>}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px]">
                          <div>{s.profile}</div>
                          {s.sandbox_type && <div className="text-[10px] text-cyan-700 dark:text-cyan-400">type:{s.sandbox_type}</div>}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px]" onClick={(e) => e.stopPropagation()}>
                          {s.assigned_node ? <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline font-medium">{s.assigned_node}</Link>
                            : <span className="text-slate-500 dark:text-slate-400">{s.last_node ? `(${s.last_node})` : '—'}</span>}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-400">e{s.lease_epoch}{s.sync_revision != null ? ` · r${s.sync_revision}` : ''}</td>
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">{formatRelativeTime(s.last_active_at)}</td>
                        {isAdmin && (
                          <td className="py-2.5 pr-4" onClick={(e) => e.stopPropagation()}>
                            <div className="flex items-center justify-end gap-1">
                              {canWake && (
                                <button type="button" disabled={busy} title="Start / Wake" aria-label={`Start or wake ${s.name ?? s.id}`} onClick={() => void runAction(s.id, 'Sandbox started', () => api.startSandbox(s.id))} className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/15 disabled:opacity-40 cursor-pointer">
                                  <Play className="h-3.5 w-3.5" /><span className="hidden xl:inline">Wake</span>
                                </button>
                              )}
                              {iconActs.map((a) => (
                                <button key={a.title} type="button" disabled={busy} title={a.title} aria-label={`${a.title} ${s.name ?? s.id}`} onClick={a.onClick} className={`rounded p-1.5 disabled:opacity-40 cursor-pointer ${a.cls}`}>
                                  {a.icon}
                                </button>
                              ))}
                            </div>
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="border-t border-hairline px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-400">
              <div className="font-mono text-[11px]">Showing {(safePage - 1) * pageSize + 1}–{Math.min(safePage * pageSize, filtered.length)} of {filtered.length}</div>
              <div className="flex items-center gap-2">
                <label className="inline-flex items-center gap-1.5 text-[11px]">
                  <span>{t('sandboxes.pageSize')}:</span>
                  <select value={pageSize} onChange={(e) => setPageSize(Number(e.target.value))} className="rounded border border-hairline bg-white dark:bg-[#0d1118] px-1.5 py-0.5 font-mono text-[11px]">
                    {[20, 50, 100].map((n) => <option key={n} value={n}>{n}</option>)}
                  </select>
                </label>
                <div className="inline-flex items-center gap-1">
                  <Btn size="xs" disabled={safePage <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}><ChevronLeft className="h-3 w-3" /> {t('sandboxes.prev')}</Btn>
                  <span className="px-1.5 font-mono text-[11px]">{safePage} / {totalPages}</span>
                  <Btn size="xs" disabled={safePage >= totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))}>{t('sandboxes.next')} <ChevronRight className="h-3 w-3" /></Btn>
                </div>
              </div>
            </div>
          </>
        )}
      </Card>

      <SlideOver open={createOpen} onClose={() => setCreateOpen(false)} title="Create Sandbox" subtitle="Provision a new isolated sandbox from a Profile or SandboxType (claims Warm Pool when available)" widthClass="max-w-xl">
        <form onSubmit={(e) => void handleCreate(e)} className="space-y-4 text-xs">
          <ModeToggle value={cf.mode} onChange={(m) => setCf((f) => ({ ...f, mode: m }))} options={[{ value: 'profile', label: 'From Profile' }, { value: 'type', label: 'From SandboxType (MCP)' }]} />
          {cf.mode === 'profile' ? (
            <Field label="Profile" required htmlFor="create-sbx-profile">
              <Select id="create-sbx-profile" mono required value={cf.profile} onChange={(e) => setCf((f) => ({ ...f, profile: e.target.value }))} className="py-2">
                <option value="">Select a profile…</option>
                {profiles.map((p) => <option key={p.name} value={p.name}>{p.name} (image: {p.image})</option>)}
              </Select>
            </Field>
          ) : (
            <Field label="SandboxType" required htmlFor="create-sbx-type">
              <Select id="create-sbx-type" mono required value={cf.type} onChange={(e) => setCf((f) => ({ ...f, type: e.target.value }))} className="py-2">
                <option value="">Select a SandboxType…</option>
                {types.map((tp) => <option key={tp.name} value={tp.name}>{tp.name} (profile: {tp.profile}, {tp.tools.length} tools)</option>)}
              </Select>
            </Field>
          )}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Friendly Name (optional)" htmlFor="create-sbx-name"><Input id="create-sbx-name" mono value={cf.name} onChange={(e) => setCf((f) => ({ ...f, name: e.target.value }))} placeholder="agent-session-01" /></Field>
            <Field label="Idle TTL Override (secs)" htmlFor="create-sbx-ttl"><Input id="create-sbx-ttl" mono type="number" min={0} value={cf.idleTtl} onChange={(e) => setCf((f) => ({ ...f, idleTtl: e.target.value }))} placeholder="inherit from profile" /></Field>
          </div>
          <Field label="Idempotency-Key (optional)" htmlFor="create-sbx-idem"><Input id="create-sbx-idem" mono value={cf.idemKey} onChange={(e) => setCf((f) => ({ ...f, idemKey: e.target.value }))} placeholder="leave blank for fresh creation" /></Field>
          <div className="flex flex-wrap gap-5">
            <CheckBox checked={cf.autoStart} onChange={(v) => setCf((f) => ({ ...f, autoStart: v }))} label="Auto-start immediately" />
            <CheckBox checked={cf.requireLinux} onChange={(v) => setCf((f) => ({ ...f, requireLinux: v }))} label="Require Linux namespace execution node" />
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Extra Env (KEY=VALUE per line)" htmlFor="create-sbx-env"><Textarea id="create-sbx-env" mono rows={3} value={cf.env} onChange={(e) => setCf((f) => ({ ...f, env: e.target.value }))} /></Field>
            <Field label="Node Selector (KEY=VALUE per line)" htmlFor="create-sbx-sel"><Textarea id="create-sbx-sel" mono rows={3} value={cf.selector} onChange={(e) => setCf((f) => ({ ...f, selector: e.target.value }))} /></Field>
          </div>
          <div className="pt-2 border-t border-hairline"><MountsEditor value={cf.mounts} onChange={(mounts) => setCf((f) => ({ ...f, mounts }))} compact /></div>
          <div className="flex justify-end gap-2 pt-3 border-t border-hairline">
            <Btn onClick={() => setCreateOpen(false)}>Cancel</Btn>
            <Btn type="submit" variant="primary" size="md" disabled={creating}>{creating ? 'Creating…' : 'Create Sandbox'}</Btn>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!migrateTarget} onClose={() => setMigrateTarget(null)}
        onConfirm={() => { if (migrateTarget) void runAction(migrateTarget.id, 'Sandbox migrated', () => api.migrateSandbox(migrateTarget.id, migrateNode || undefined)).then(() => setMigrateTarget(null)); }}
        title={`Migrate sandbox ${migrateTarget?.name ?? migrateTarget?.id ?? ''}`}
        description="Flushes workspace checkpoint to Object Storage, fences the current lease epoch, and wakes the sandbox on another Ready worker."
        confirmLabel="Migrate" busy={busyId === migrateTarget?.id}
        extra={
          <Field label="Target Worker Node" htmlFor="migrate-target-node">
            <Select id="migrate-target-node" mono value={migrateNode} onChange={(e) => setMigrateNode(e.target.value)}>
              <option value="">Auto-select best node</option>
              {readyNodes.filter((n) => n.node_id !== migrateTarget?.assigned_node).map((n) => <option key={n.node_id} value={n.node_id}>{n.node_id} ({n.active_sandboxes}/{n.max_sandboxes})</option>)}
            </Select>
          </Field>
        }
      />

      <ConfirmModal
        open={!!destroyTarget} onClose={() => setDestroyTarget(null)}
        onConfirm={() => { if (destroyTarget) void runAction(destroyTarget.id, 'Sandbox destroyed', () => api.deleteSandbox(destroyTarget.id, keepRemote)).then(() => setDestroyTarget(null)); }}
        title={`Destroy sandbox ${destroyTarget?.name ?? destroyTarget?.id ?? ''}?`}
        description="Permanently terminates this sandbox instance and cleans up worker storage."
        confirmLabel="Destroy" danger busy={busyId === destroyTarget?.id}
        extra={<CheckBox checked={keepRemote} onChange={setKeepRemote} label="Keep remote object-store backup (?keep_remote=true)" className="text-slate-600 dark:text-slate-300" />}
      />

      <ConfirmModal
        open={bulkDestroyOpen} onClose={() => setBulkDestroyOpen(false)}
        onConfirm={() => void runBulk([...selectedIds], 'Bulk Destroy', (id) => api.deleteSandbox(id, false)).then(() => setBulkDestroyOpen(false))}
        title={`Destroy ${selectedIds.size} selected sandbox(es)?`}
        description="Permanently destroys all selected sandboxes and cleans up their worker storage."
        confirmLabel="Destroy Selected" danger busy={bulkBusy}
      />

      <ConfirmModal
        open={cleanDeadOpen} onClose={() => setCleanDeadOpen(false)}
        onConfirm={() => void runBulk(deadSandboxes.map((s) => s.id), 'Clean Terminated / Failed', (id) => api.deleteSandbox(id, false)).then(() => setCleanDeadOpen(false))}
        title={`Purge ${deadSandboxes.length} terminated / failed sandbox(es)?`}
        description="Deletes every sandbox currently in Terminated or Failed state to keep the cluster list clean."
        confirmLabel="Clean All" danger busy={bulkBusy}
      />

      <ForkSandboxModal sandbox={forkTarget} onClose={() => setForkTarget(null)} onForked={(child) => navigate(`/sandboxes/${encodeURIComponent(child.id)}`)} />
    </div>
  );
}
