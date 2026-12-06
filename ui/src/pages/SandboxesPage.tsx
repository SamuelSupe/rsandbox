import React, { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowDown,
  ArrowRightLeft,
  ArrowUp,
  ArrowUpDown,
  Box,
  ChevronLeft,
  ChevronRight,
  GitFork,
  Lock,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Save,
  Search,
  Sparkles,
  Square,
  Trash2,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../api/client';
import type {
  NodeRecord,
  SandboxInstance,
  SandboxProfile,
  SandboxState,
  SandboxType,
  VolumeMountRequest,
} from '../api/types';
import { useI18n } from '../state/i18n';
import { usePolling } from '../state/polling';
import { useToast } from '../state/toast';
import { SandboxStateBadge } from '../components/StatusBadge';
import { SlideOver, ConfirmModal } from '../components/SlideOver';
import { CopyButton } from '../components/CopyButton';
import { ForkSandboxModal } from '../components/ForkSandboxModal';
import { MountsEditor, cleanVolumeMounts } from '../components/MountsEditor';
import { formatRelativeTime } from '../utils/format';
import { parseKvLines } from '../utils/kv';

const STATE_GROUPS: { key: string; label: string; states: SandboxState[] | null }[] = [
  { key: 'all', label: 'All', states: null },
  { key: 'active', label: 'Running / Active', states: ['running', 'provisioning', 'migrating'] },
  { key: 'warm', label: 'Warm Pool', states: ['warm_pooled'] },
  {
    key: 'sleeping',
    label: 'Hibernated / Stopped',
    states: ['hibernated', 'hibernating', 'stopped', 'stopping', 'created'],
  },
  { key: 'issues', label: 'Failed', states: ['failed'] },
  { key: 'terminated', label: 'Terminated', states: ['terminated', 'terminating'] },
];

const STATE_TO_GROUP = new Map<SandboxState, string>();
for (const g of STATE_GROUPS) {
  if (g.states) {
    for (const st of g.states) {
      STATE_TO_GROUP.set(st, g.key);
    }
  }
}

export function SandboxesPage() {
  const navigate = useNavigate();
  const { t } = useI18n();
  const { tick, markUpdated, triggerRefresh, reportReachabilityFailure, reportReachabilitySuccess } =
    usePolling();
  const { pushError, pushSuccess } = useToast();

  const [sandboxes, setSandboxes] = useState<SandboxInstance[]>([]);
  const [profiles, setProfiles] = useState<SandboxProfile[]>([]);
  const [types, setTypes] = useState<SandboxType[]>([]);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [stateGroup, setStateGroup] = useState('all');
  const [profileFilter, setProfileFilter] = useState('');
  const [search, setSearch] = useState('');

  // Sorting, pagination, and multi-select bulk actions
  type SortKey = 'name' | 'state' | 'profile' | 'last_active_at' | 'created_at';
  const [sortKey, setSortKey] = useState<SortKey>('last_active_at');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkDestroyOpen, setBulkDestroyOpen] = useState(false);
  const [cleanDeadOpen, setCleanDeadOpen] = useState(false);

  // Create drawer
  const [createOpen, setCreateOpen] = useState(false);
  const [createMode, setCreateMode] = useState<'profile' | 'type'>('profile');
  const [selectedProfile, setSelectedProfile] = useState('');
  const [selectedType, setSelectedType] = useState('');
  const [sbxName, setSbxName] = useState('');
  const [idemKey, setIdemKey] = useState('');
  const [idleTtl, setIdleTtl] = useState('');
  const [autoStart, setAutoStart] = useState(true);
  const [requireLinux, setRequireLinux] = useState(false);
  const [envText, setEnvText] = useState('');
  const [selectorText, setSelectorText] = useState('');
  const [createMounts, setCreateMounts] = useState<VolumeMountRequest[]>([]);
  const [creating, setCreating] = useState(false);

  // Row modals
  const [busyId, setBusyId] = useState<string | null>(null);
  const [destroyTarget, setDestroyTarget] = useState<SandboxInstance | null>(null);
  const [keepRemote, setKeepRemote] = useState(false);
  const [migrateTarget, setMigrateTarget] = useState<SandboxInstance | null>(null);
  const [migrateNode, setMigrateNode] = useState('');
  const [forkTarget, setForkTarget] = useState<SandboxInstance | null>(null);

  useEffect(() => {
    const ac = new AbortController();
    const load = async () => {
      try {
        const [sList, pList, tList, nList] = await Promise.all([
          api.listSandboxes(ac.signal),
          api.listProfiles(ac.signal).catch(() => [] as SandboxProfile[]),
          api.listTypes(ac.signal).catch(() => [] as SandboxType[]),
          api.listNodes(ac.signal).catch(() => [] as NodeRecord[]),
        ]);
        if (ac.signal.aborted) return;
        setSandboxes(sList);
        setProfiles(pList);
        setTypes(tList);
        setNodes(nList);
        setLoadError(null);
        markUpdated();
        reportReachabilitySuccess();
      } catch (err) {
        if (ac.signal.aborted || isAbortError(err)) return;
        setLoadError(describeError(err));
        reportReachabilityFailure(err);
        pushError('Failed to load sandboxes', err, 'sandboxes-load-error');
      } finally {
        if (!ac.signal.aborted) setLoading(false);
      }
    };
    void load();
    return () => ac.abort();
  }, [tick, markUpdated, pushError, reportReachabilityFailure, reportReachabilitySuccess]);

  const filtered = useMemo(() => {
    const grp = STATE_GROUPS.find((g) => g.key === stateGroup);
    const q = search.trim().toLowerCase();
    const list = sandboxes.filter((s) => {
      if (grp?.states && !grp.states.includes(s.state)) return false;
      if (profileFilter && s.profile !== profileFilter) return false;
      if (q) {
        const hit =
          s.id.toLowerCase().includes(q) ||
          (s.name ?? '').toLowerCase().includes(q) ||
          s.profile.toLowerCase().includes(q) ||
          (s.sandbox_type ?? '').toLowerCase().includes(q) ||
          (s.assigned_node ?? '').toLowerCase().includes(q);
        if (!hit) return false;
      }
      return true;
    });
    const dir = sortDir === 'asc' ? 1 : -1;
    return list.sort((a, b) => {
      switch (sortKey) {
        case 'name':
          return (a.name ?? a.id).localeCompare(b.name ?? b.id) * dir;
        case 'state':
          return a.state.localeCompare(b.state) * dir;
        case 'profile':
          return a.profile.localeCompare(b.profile) * dir;
        case 'created_at':
          return (Date.parse(a.created_at) - Date.parse(b.created_at)) * dir;
        case 'last_active_at':
        default:
          return (Date.parse(a.last_active_at) - Date.parse(b.last_active_at)) * dir;
      }
    });
  }, [sandboxes, stateGroup, profileFilter, search, sortKey, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const paged = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filtered.slice(start, start + pageSize);
  }, [filtered, safePage, pageSize]);

  useEffect(() => {
    setPage(1);
  }, [stateGroup, profileFilter, search, pageSize]);

  // Keep selectedIds synced to still-present sandboxes
  useEffect(() => {
    const existing = new Set(sandboxes.map((s) => s.id));
    setSelectedIds((prev) => {
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (existing.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [sandboxes]);

  const toggleSort = (key: typeof sortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortDir(key === 'name' || key === 'profile' || key === 'state' ? 'asc' : 'desc');
    }
  };

  const renderSortIcon = (key: typeof sortKey) => {
    if (sortKey !== key) return <ArrowUpDown className="h-3 w-3 opacity-40" />;
    return sortDir === 'asc' ? (
      <ArrowUp className="h-3 w-3 text-emerald-500" />
    ) : (
      <ArrowDown className="h-3 w-3 text-emerald-500" />
    );
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const allOnPageSelected = paged.length > 0 && paged.every((s) => selectedIds.has(s.id));
  const toggleSelectPage = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allOnPageSelected) {
        paged.forEach((s) => next.delete(s.id));
      } else {
        paged.forEach((s) => next.add(s.id));
      }
      return next;
    });
  };

  const groupCounts = useMemo(() => {
    const counts: Record<string, number> = { all: sandboxes.length };
    for (const g of STATE_GROUPS) {
      if (g.states) counts[g.key] = 0;
    }
    for (const s of sandboxes) {
      const grp = STATE_TO_GROUP.get(s.state);
      if (grp) counts[grp] += 1;
    }
    return counts;
  }, [sandboxes]);

  const deadSandboxes = useMemo(
    () => sandboxes.filter((s) => s.state === 'terminated' || s.state === 'failed'),
    [sandboxes],
  );

  const runBulk = async (
    ids: string[],
    label: string,
    fn: (id: string) => Promise<unknown>,
  ) => {
    if (ids.length === 0) return;
    setBulkBusy(true);
    let ok = 0;
    let failed = 0;
    const CONCURRENCY = 6;
    let cursor = 0;
    const worker = async () => {
      while (cursor < ids.length) {
        const id = ids[cursor++];
        try {
          await fn(id);
          ok += 1;
        } catch {
          failed += 1;
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, ids.length) }, () => worker()));
    setBulkBusy(false);
    setSelectedIds(new Set());
    if (failed === 0) {
      pushSuccess(label, `Completed on ${ok} sandbox(es).`);
    } else {
      pushError(`${label} partially failed`, `${ok} succeeded, ${failed} failed.`);
    }
    triggerRefresh();
  };

  const hasActiveFilters = stateGroup !== 'all' || Boolean(profileFilter) || Boolean(search.trim());

  const clearFilters = () => {
    setStateGroup('all');
    setProfileFilter('');
    setSearch('');
  };

  const openCreate = () => {
    setCreateMode(profiles.length > 0 ? 'profile' : types.length > 0 ? 'type' : 'profile');
    setSelectedProfile(profiles[0]?.name ?? '');
    setSelectedType(types[0]?.name ?? '');
    setSbxName('');
    setIdemKey('');
    setIdleTtl('');
    setAutoStart(true);
    setRequireLinux(false);
    setEnvText('');
    setSelectorText('');
    setCreateMounts([]);
    setCreateOpen(true);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const mounts = cleanVolumeMounts(createMounts);
      const req = {
        ...(createMode === 'type'
          ? { sandbox_type: selectedType }
          : { profile: selectedProfile }),
        ...(sbxName.trim() ? { name: sbxName.trim() } : {}),
        ...(idleTtl.trim() ? { idle_ttl_secs: Number(idleTtl) } : {}),
        ...(mounts.length > 0 ? { mounts } : {}),
        auto_start: autoStart,
        require_linux_exec: requireLinux,
        env: parseKvLines(envText),
        node_selector: parseKvLines(selectorText),
      };
      const created = await api.createSandbox(req, idemKey.trim() || undefined);
      pushSuccess('Sandbox created', `${created.name ?? created.id} (${created.state})`);
      setCreateOpen(false);
      navigate(`/sandboxes/${encodeURIComponent(created.id)}`);
    } catch (err) {
      pushError('Create sandbox failed', err);
    } finally {
      setCreating(false);
    }
  };

  const runAction = async (id: string, label: string, fn: () => Promise<unknown>) => {
    setBusyId(id);
    try {
      await fn();
      pushSuccess(label, id);
      triggerRefresh();
    } catch (err) {
      pushError(`${label} failed`, err);
    } finally {
      setBusyId(null);
    }
  };

  const readyNodes = nodes.filter((n) => n.state === 'ready');

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by state">
          {STATE_GROUPS.map((g) => {
            const count = groupCounts[g.key] ?? 0;
            return (
              <button
                key={g.key}
                type="button"
                aria-pressed={stateGroup === g.key}
                onClick={() => setStateGroup(g.key)}
                className={`rounded-lg border px-2.5 py-1 text-xs font-medium cursor-pointer transition-colors ${
                  stateGroup === g.key
                    ? 'border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                    : 'border-hairline bg-white dark:bg-[#12161f] text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                }`}
              >
                {g.label} <span className="font-mono text-[10px] opacity-75 ml-0.5">{count}</span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {deadSandboxes.length > 0 && (
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => setCleanDeadOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 cursor-pointer disabled:opacity-50"
            >
              <Sparkles className="h-3.5 w-3.5" />
              {t('sandboxes.cleanDead')} ({deadSandboxes.length})
            </button>
          )}
          <button
            type="button"
            onClick={openCreate}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer shrink-0"
          >
            <Plus className="h-3.5 w-3.5" />
            Create Sandbox
          </button>
        </div>
      </div>

      {/* Contextual Bulk Action Bar */}
      {selectedIds.size > 0 && (
        <div className="surface-card rounded-xl border-emerald-500/35 bg-emerald-500/8 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2">
            <span className="font-semibold text-emerald-700 dark:text-emerald-300">
              {t('sandboxes.selected', { count: selectedIds.size })}
            </span>
            <button
              type="button"
              onClick={() => setSelectedIds(new Set())}
              className="text-[11px] text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 underline cursor-pointer"
            >
              Clear
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() =>
                void runBulk(Array.from(selectedIds), 'Bulk Hibernate', (id) =>
                  api.shutdownSandbox(id, { mode: 'hibernate' }),
                )
              }
              className="inline-flex items-center gap-1 rounded-lg border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-1 font-medium text-indigo-700 dark:text-indigo-300 hover:bg-indigo-500/20 cursor-pointer disabled:opacity-50"
            >
              <Pause className="h-3.5 w-3.5" /> {t('sandboxes.bulkHibernate')}
            </button>
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() =>
                void runBulk(Array.from(selectedIds), 'Bulk Stop', (id) =>
                  api.shutdownSandbox(id, { mode: 'stop' }),
                )
              }
              className="inline-flex items-center gap-1 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 font-medium text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 cursor-pointer disabled:opacity-50"
            >
              <Square className="h-3.5 w-3.5" /> {t('sandboxes.bulkStop')}
            </button>
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => setBulkDestroyOpen(true)}
              className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-2.5 py-1 font-medium text-white hover:bg-rose-500 cursor-pointer disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" /> {t('sandboxes.bulkDestroy')}
            </button>
          </div>
        </div>
      )}

      {/* Search & Profile Filter */}
      <div className="flex flex-wrap items-center gap-2.5 text-xs">
        <div className="relative flex-1 min-w-[200px] sm:max-w-sm">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            aria-label="Search sandboxes by ID, name, profile, or node"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search ID, name, profile, node…"
            className="w-full rounded-lg border border-hairline bg-white dark:bg-[#12161f] pl-8 pr-3 py-1.5 text-xs focus:border-emerald-500 focus:outline-none"
          />
        </div>
        <select
          aria-label="Filter sandboxes by profile"
          value={profileFilter}
          onChange={(e) => setProfileFilter(e.target.value)}
          className="w-full sm:w-auto rounded-lg border border-hairline bg-white dark:bg-[#12161f] px-2.5 py-1.5 font-mono text-xs"
        >
          <option value="">All Profiles</option>
          {profiles.map((p) => (
            <option key={p.name} value={p.name}>
              {p.name}
            </option>
          ))}
        </select>
        {hasActiveFilters && (
          <button
            type="button"
            onClick={clearFilters}
            className="rounded-lg border border-hairline px-2.5 py-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            Clear filters
          </button>
        )}
      </div>

      {loadError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-300 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span className="break-words">{loadError}</span>
          </div>
          <button
            type="button"
            onClick={triggerRefresh}
            className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1 font-medium text-white hover:bg-rose-500 cursor-pointer shrink-0"
          >
            <RefreshCw className="h-3 w-3" />
            Retry
          </button>
        </div>
      )}

      {/* Sandboxes Content */}
      <div className="surface-card rounded-xl overflow-hidden">
        {loading && sandboxes.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">Loading sandboxes…</div>
        ) : sandboxes.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-600 dark:text-slate-400 space-y-3">
            <Box className="mx-auto h-8 w-8 text-slate-400" />
            <div className="text-sm font-medium text-slate-800 dark:text-slate-200">
              No sandboxes created yet
            </div>
            <p className="mx-auto max-w-md">
              Launch an isolated sandbox from any configured Profile or MCP SandboxType to run
              commands, edit workspace files, query SQLite, and manage secrets.
            </p>
            <div className="pt-1 flex justify-center gap-2">
              {profiles.length === 0 && types.length === 0 ? (
                <Link
                  to="/profiles"
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
                >
                  Create a Profile first
                </Link>
              ) : (
                <button
                  type="button"
                  onClick={openCreate}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer"
                >
                  <Plus className="h-3.5 w-3.5" />
                  Create your first sandbox
                </button>
              )}
            </div>
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-600 dark:text-slate-400 space-y-2.5">
            <Box className="mx-auto h-7 w-7 text-slate-400" />
            <div>No sandboxes match the current filters.</div>
            <button
              type="button"
              onClick={clearFilters}
              className="rounded-lg border border-hairline px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              Clear filters
            </button>
          </div>
        ) : (
          <>
            {/* Mobile / Narrow Cards (< md) */}
            <div className="divide-y divide-slate-200/60 dark:divide-slate-800/70 md:hidden">
              {paged.map((s) => {
                const busy = busyId === s.id;
                const canWake =
                  s.state === 'created' ||
                  s.state === 'hibernated' ||
                  s.state === 'stopped' ||
                  s.state === 'failed';
                const isRunning = s.state === 'running';
                const isTerminated = s.state === 'terminated';

                return (
                  <div key={`${s.id}-card`} className="p-3.5 space-y-2.5 text-xs">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <Link
                            to={`/sandboxes/${encodeURIComponent(s.id)}`}
                            className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 hover:underline truncate"
                          >
                            {s.name ?? s.id}
                          </Link>
                          {s.encrypted && <Lock className="h-3 w-3 text-indigo-400 shrink-0" />}
                        </div>
                        <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          {s.id}
                        </div>
                      </div>
                      <SandboxStateBadge state={s.state} />
                    </div>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                      <span>profile={s.profile}</span>
                      <span>
                        node=
                        {s.assigned_node ? (
                          <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline">
                            {s.assigned_node}
                          </Link>
                        ) : (
                          '—'
                        )}
                      </span>
                      <span>
                        e{s.lease_epoch}
                        {s.sync_revision !== null && s.sync_revision !== undefined
                          ? `·r${s.sync_revision}`
                          : ''}
                      </span>
                      <span>{formatRelativeTime(s.last_active_at)}</span>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      <Link
                        to={`/sandboxes/${encodeURIComponent(s.id)}`}
                        className="inline-flex items-center gap-1 rounded-md border border-hairline px-2 py-1 text-[11px] font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        Open
                        <ChevronRight className="h-3 w-3" />
                      </Link>
                      {canWake && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void runAction(s.id, 'Sandbox started', () => api.startSandbox(s.id))
                          }
                          className="inline-flex items-center gap-1 rounded-md bg-emerald-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-emerald-500 disabled:opacity-40 cursor-pointer"
                        >
                          <Play className="h-3 w-3" />
                          Wake
                        </button>
                      )}
                      {isRunning && (
                        <>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              void runAction(s.id, 'Sandbox hibernated', () =>
                                api.shutdownSandbox(s.id, { mode: 'hibernate' }),
                              )
                            }
                            className="inline-flex items-center gap-1 rounded-md border border-hairline px-2 py-1 text-[11px] hover:bg-indigo-500/10 cursor-pointer"
                          >
                            <Pause className="h-3 w-3 text-indigo-400" />
                            Hibernate
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() =>
                              void runAction(s.id, 'Sandbox stopped', () =>
                                api.shutdownSandbox(s.id, { mode: 'stop' }),
                              )
                            }
                            className="inline-flex items-center gap-1 rounded-md border border-hairline px-2 py-1 text-[11px] hover:bg-amber-500/10 cursor-pointer"
                          >
                            <Square className="h-3 w-3 text-amber-500" />
                            Stop
                          </button>
                        </>
                      )}
                      {!isTerminated && (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => {
                            setKeepRemote(false);
                            setDestroyTarget(s);
                          }}
                          className="ml-auto inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-700 dark:text-rose-300 cursor-pointer"
                        >
                          <Trash2 className="h-3 w-3" />
                          Destroy
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            {/* Desktop / Tablet Table (md+) */}
            <div className="hidden md:block overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-600 dark:text-slate-400">
                    <th className="py-2.5 pl-4 pr-2 w-8">
                      <input
                        type="checkbox"
                        checked={allOnPageSelected}
                        onChange={toggleSelectPage}
                        aria-label="Select all sandboxes on this page"
                        className="cursor-pointer"
                      />
                    </th>
                    <th
                      className="py-2.5 pr-3 font-medium"
                      aria-sort={
                        sortKey === 'name'
                          ? sortDir === 'asc'
                            ? 'ascending'
                            : 'descending'
                          : 'none'
                      }
                    >
                      <button
                        type="button"
                        onClick={() => toggleSort('name')}
                        className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                      >
                        Sandbox {renderSortIcon('name')}
                      </button>
                    </th>
                    <th
                      className="py-2.5 pr-3 font-medium"
                      aria-sort={
                        sortKey === 'state'
                          ? sortDir === 'asc'
                            ? 'ascending'
                            : 'descending'
                          : 'none'
                      }
                    >
                      <button
                        type="button"
                        onClick={() => toggleSort('state')}
                        className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                      >
                        State {renderSortIcon('state')}
                      </button>
                    </th>
                    <th
                      className="py-2.5 pr-3 font-medium"
                      aria-sort={
                        sortKey === 'profile'
                          ? sortDir === 'asc'
                            ? 'ascending'
                            : 'descending'
                          : 'none'
                      }
                    >
                      <button
                        type="button"
                        onClick={() => toggleSort('profile')}
                        className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                      >
                        Profile / Type {renderSortIcon('profile')}
                      </button>
                    </th>
                    <th className="py-2.5 pr-3 font-medium">Node</th>
                    <th className="py-2.5 pr-3 font-medium">Epoch / Rev</th>
                    <th
                      className="py-2.5 pr-3 font-medium"
                      aria-sort={
                        sortKey === 'last_active_at'
                          ? sortDir === 'asc'
                            ? 'ascending'
                            : 'descending'
                          : 'none'
                      }
                    >
                      <button
                        type="button"
                        onClick={() => toggleSort('last_active_at')}
                        className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                      >
                        Last Active {renderSortIcon('last_active_at')}
                      </button>
                    </th>
                    <th className="py-2.5 pr-4 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                  {paged.map((s) => {
                    const busy = busyId === s.id;
                    const canWake =
                      s.state === 'created' ||
                      s.state === 'hibernated' ||
                      s.state === 'stopped' ||
                      s.state === 'failed';
                    const isRunning = s.state === 'running';
                    const isTerminated = s.state === 'terminated';
                    const isSelected = selectedIds.has(s.id);

                    return (
                      <tr
                        key={s.id}
                        onClick={() => navigate(`/sandboxes/${encodeURIComponent(s.id)}`)}
                        className={`hover:bg-slate-50 dark:hover:bg-slate-800/30 transition-colors cursor-pointer ${
                          isSelected ? 'bg-emerald-500/5' : ''
                        }`}
                      >
                        <td
                          className="py-2.5 pl-4 pr-2"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={() => toggleSelect(s.id)}
                            aria-label={`Select sandbox ${s.name ?? s.id}`}
                            className="cursor-pointer"
                          />
                        </td>
                        <td className="py-2.5 pr-3">
                          <div className="flex items-center gap-1.5">
                            <Link
                              to={`/sandboxes/${encodeURIComponent(s.id)}`}
                              onClick={(e) => e.stopPropagation()}
                              className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 hover:underline inline-flex items-center gap-0.5"
                            >
                              {s.name ?? s.id}
                              <ChevronRight className="h-3.5 w-3.5 opacity-60" />
                            </Link>
                            {s.encrypted && (
                              <span title="Encrypted workspace">
                                <Lock className="h-3 w-3 text-indigo-400" />
                              </span>
                            )}
                          </div>
                          <div
                            className="flex items-center gap-1 text-[11px] font-mono text-slate-500 dark:text-slate-400"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <span>{s.id}</span>
                            <CopyButton value={s.id} />
                            {s.forked_from && (
                              <span
                                title={`Forked from ${s.forked_from}`}
                                className="inline-flex items-center gap-0.5 text-[10px] text-emerald-600 dark:text-emerald-400"
                              >
                                <GitFork className="h-2.5 w-2.5" />
                                fork
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <SandboxStateBadge state={s.state} />
                          {s.last_error && (
                            <div
                              className="mt-1 max-w-[200px] truncate text-[10px] text-rose-600 dark:text-rose-400"
                              title={s.last_error}
                            >
                              {s.last_error}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px]">
                          <div>{s.profile}</div>
                          {s.sandbox_type && (
                            <div className="text-[10px] text-cyan-700 dark:text-cyan-400">
                              type:{s.sandbox_type}
                            </div>
                          )}
                        </td>
                        <td
                          className="py-2.5 pr-3 font-mono text-[11px]"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {s.assigned_node ? (
                            <Link
                              to="/nodes"
                              className="text-sky-700 dark:text-sky-400 hover:underline font-medium"
                            >
                              {s.assigned_node}
                            </Link>
                          ) : (
                            <span className="text-slate-500 dark:text-slate-400">
                              {s.last_node ? `(${s.last_node})` : '—'}
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                          e{s.lease_epoch}
                          {s.sync_revision !== null && s.sync_revision !== undefined
                            ? ` · r${s.sync_revision}`
                            : ''}
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {formatRelativeTime(s.last_active_at)}
                        </td>
                        <td className="py-2.5 pr-4" onClick={(e) => e.stopPropagation()}>
                          <div className="flex items-center justify-end gap-1">
                            {canWake && (
                              <button
                                type="button"
                                disabled={busy}
                                title="Start / Wake"
                                aria-label={`Start or wake ${s.name ?? s.id}`}
                                onClick={() =>
                                  void runAction(s.id, 'Sandbox started', () =>
                                    api.startSandbox(s.id),
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-emerald-700 dark:text-emerald-400 hover:bg-emerald-500/15 disabled:opacity-40 cursor-pointer"
                              >
                                <Play className="h-3.5 w-3.5" />
                                <span className="hidden xl:inline">Wake</span>
                              </button>
                            )}
                            {isRunning && (
                              <>
                                <button
                                  type="button"
                                  disabled={busy}
                                  title="Checkpoint"
                                  aria-label={`Checkpoint ${s.name ?? s.id}`}
                                  onClick={() =>
                                    void runAction(s.id, 'Checkpoint complete', () =>
                                      api.checkpointSandbox(s.id),
                                    )
                                  }
                                  className="rounded p-1.5 text-sky-600 dark:text-sky-400 hover:bg-sky-500/15 disabled:opacity-40 cursor-pointer"
                                >
                                  <Save className="h-3.5 w-3.5" />
                                </button>
                                <button
                                  type="button"
                                  disabled={busy}
                                  title="Hibernate"
                                  aria-label={`Hibernate ${s.name ?? s.id}`}
                                  onClick={() =>
                                    void runAction(s.id, 'Sandbox hibernated', () =>
                                      api.shutdownSandbox(s.id, { mode: 'hibernate' }),
                                    )
                                  }
                                  className="rounded p-1.5 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-500/15 disabled:opacity-40 cursor-pointer"
                                >
                                  <Pause className="h-3.5 w-3.5" />
                                </button>
                                <button
                                  type="button"
                                  disabled={busy}
                                  title="Stop"
                                  aria-label={`Stop ${s.name ?? s.id}`}
                                  onClick={() =>
                                    void runAction(s.id, 'Sandbox stopped', () =>
                                      api.shutdownSandbox(s.id, { mode: 'stop' }),
                                    )
                                  }
                                  className="rounded p-1.5 text-amber-600 dark:text-amber-400 hover:bg-amber-500/15 disabled:opacity-40 cursor-pointer"
                                >
                                  <Square className="h-3.5 w-3.5" />
                                </button>
                                <button
                                  type="button"
                                  disabled={busy}
                                  title="Migrate to another node"
                                  aria-label={`Migrate ${s.name ?? s.id}`}
                                  onClick={() => {
                                    setMigrateNode('');
                                    setMigrateTarget(s);
                                  }}
                                  className="rounded p-1.5 text-cyan-600 dark:text-cyan-400 hover:bg-cyan-500/15 disabled:opacity-40 cursor-pointer"
                                >
                                  <ArrowRightLeft className="h-3.5 w-3.5" />
                                </button>
                              </>
                            )}
                            {!isTerminated && (
                              <>
                                <button
                                  type="button"
                                  disabled={busy}
                                  title="Fork sandbox"
                                  aria-label={`Fork ${s.name ?? s.id}`}
                                  onClick={() => setForkTarget(s)}
                                  className="rounded p-1.5 text-emerald-600 dark:text-emerald-400 hover:bg-emerald-500/15 disabled:opacity-40 cursor-pointer"
                                >
                                  <GitFork className="h-3.5 w-3.5" />
                                </button>
                                <button
                                  type="button"
                                  disabled={busy}
                                  title="Destroy sandbox"
                                  aria-label={`Destroy ${s.name ?? s.id}`}
                                  onClick={() => {
                                    setKeepRemote(false);
                                    setDestroyTarget(s);
                                  }}
                                  className="rounded p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-500 disabled:opacity-40 cursor-pointer"
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Pagination Footer */}
            <div className="border-t border-hairline px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-400">
              <div className="font-mono text-[11px]">
                Showing {(safePage - 1) * pageSize + 1}–
                {Math.min(safePage * pageSize, filtered.length)} of {filtered.length}
              </div>
              <div className="flex items-center gap-2">
                <label className="inline-flex items-center gap-1.5 text-[11px]">
                  <span>{t('sandboxes.pageSize')}:</span>
                  <select
                    value={pageSize}
                    onChange={(e) => setPageSize(Number(e.target.value))}
                    className="rounded border border-hairline bg-white dark:bg-[#0d1118] px-1.5 py-0.5 font-mono text-[11px]"
                  >
                    <option value={20}>20</option>
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                  </select>
                </label>
                <div className="inline-flex items-center gap-1">
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setPage((p) => Math.max(1, p - 1))}
                    className="inline-flex items-center gap-0.5 rounded border border-hairline px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 cursor-pointer"
                  >
                    <ChevronLeft className="h-3 w-3" /> {t('sandboxes.prev')}
                  </button>
                  <span className="px-1.5 font-mono text-[11px]">
                    {safePage} / {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    className="inline-flex items-center gap-0.5 rounded border border-hairline px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 cursor-pointer"
                  >
                    {t('sandboxes.next')} <ChevronRight className="h-3 w-3" />
                  </button>
                </div>
              </div>
            </div>
          </>
        )}
      </div>

      {/* Create Sandbox SlideOver */}
      <SlideOver
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create Sandbox"
        subtitle="Provision a new isolated sandbox from a Profile or SandboxType (claims Warm Pool when available)"
        widthClass="max-w-xl"
      >
        <form onSubmit={(e) => void handleCreate(e)} className="space-y-4 text-xs">
          <div className="inline-flex rounded-lg border border-hairline p-0.5 bg-slate-50 dark:bg-[#0b0d12]">
            <button
              type="button"
              onClick={() => setCreateMode('profile')}
              className={`rounded-md px-3 py-1 font-medium cursor-pointer ${
                createMode === 'profile'
                  ? 'bg-white dark:bg-[#181e2a] shadow-sm text-emerald-700 dark:text-emerald-300'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              From Profile
            </button>
            <button
              type="button"
              onClick={() => setCreateMode('type')}
              className={`rounded-md px-3 py-1 font-medium cursor-pointer ${
                createMode === 'type'
                  ? 'bg-white dark:bg-[#181e2a] shadow-sm text-emerald-700 dark:text-emerald-300'
                  : 'text-slate-600 dark:text-slate-400'
              }`}
            >
              From SandboxType (MCP)
            </button>
          </div>

          {createMode === 'profile' ? (
            <div>
              <label htmlFor="create-sbx-profile" className="block font-medium mb-1">
                Profile <span className="text-rose-500">*</span>
              </label>
              <select
                id="create-sbx-profile"
                required
                value={selectedProfile}
                onChange={(e) => setSelectedProfile(e.target.value)}
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-2 font-mono"
              >
                <option value="">Select a profile…</option>
                {profiles.map((p) => (
                  <option key={p.name} value={p.name}>
                    {p.name} (image: {p.image})
                  </option>
                ))}
              </select>
            </div>
          ) : (
            <div>
              <label htmlFor="create-sbx-type" className="block font-medium mb-1">
                SandboxType <span className="text-rose-500">*</span>
              </label>
              <select
                id="create-sbx-type"
                required
                value={selectedType}
                onChange={(e) => setSelectedType(e.target.value)}
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-2 font-mono"
              >
                <option value="">Select a SandboxType…</option>
                {types.map((t) => (
                  <option key={t.name} value={t.name}>
                    {t.name} (profile: {t.profile}, {t.tools.length} tools)
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="create-sbx-name" className="block font-medium mb-1">
                Friendly Name (optional)
              </label>
              <input
                id="create-sbx-name"
                type="text"
                value={sbxName}
                onChange={(e) => setSbxName(e.target.value)}
                placeholder="agent-session-01"
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
              />
            </div>
            <div>
              <label htmlFor="create-sbx-ttl" className="block font-medium mb-1">
                Idle TTL Override (secs)
              </label>
              <input
                id="create-sbx-ttl"
                type="number"
                min={0}
                value={idleTtl}
                onChange={(e) => setIdleTtl(e.target.value)}
                placeholder="inherit from profile"
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
              />
            </div>
          </div>

          <div>
            <label htmlFor="create-sbx-idem" className="block font-medium mb-1">
              Idempotency-Key (optional)
            </label>
            <input
              id="create-sbx-idem"
              type="text"
              value={idemKey}
              onChange={(e) => setIdemKey(e.target.value)}
              placeholder="leave blank for fresh creation"
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
            />
          </div>

          <div className="flex flex-wrap gap-5">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={autoStart}
                onChange={(e) => setAutoStart(e.target.checked)}
              />
              <span>Auto-start immediately</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={requireLinux}
                onChange={(e) => setRequireLinux(e.target.checked)}
              />
              <span>Require Linux namespace execution node</span>
            </label>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="create-sbx-env" className="block font-medium mb-1">
                Extra Env (KEY=VALUE per line)
              </label>
              <textarea
                id="create-sbx-env"
                rows={3}
                value={envText}
                onChange={(e) => setEnvText(e.target.value)}
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2 font-mono text-xs"
              />
            </div>
            <div>
              <label htmlFor="create-sbx-sel" className="block font-medium mb-1">
                Node Selector (KEY=VALUE per line)
              </label>
              <textarea
                id="create-sbx-sel"
                rows={3}
                value={selectorText}
                onChange={(e) => setSelectorText(e.target.value)}
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2 font-mono text-xs"
              />
            </div>
          </div>

          <div className="pt-2 border-t border-hairline">
            <MountsEditor value={createMounts} onChange={setCreateMounts} compact />
          </div>

          <div className="flex justify-end gap-2 pt-3 border-t border-hairline">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="rounded-lg border border-hairline px-3 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              className="rounded-lg bg-emerald-600 px-4 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
            >
              {creating ? 'Creating…' : 'Create Sandbox'}
            </button>
          </div>
        </form>
      </SlideOver>

      {/* Migrate Modal */}
      <ConfirmModal
        open={!!migrateTarget}
        onClose={() => setMigrateTarget(null)}
        onConfirm={() => {
          if (!migrateTarget) return;
          void runAction(migrateTarget.id, 'Sandbox migrated', () =>
            api.migrateSandbox(migrateTarget.id, migrateNode || undefined),
          ).then(() => setMigrateTarget(null));
        }}
        title={`Migrate sandbox ${migrateTarget?.name ?? migrateTarget?.id ?? ''}`}
        description="Flushes workspace checkpoint to Object Storage, fences the current lease epoch, and wakes the sandbox on another Ready worker."
        confirmLabel="Migrate"
        busy={busyId === migrateTarget?.id}
        extra={
          <div className="text-xs">
            <label htmlFor="migrate-target-node" className="block font-medium mb-1">
              Target Worker Node
            </label>
            <select
              id="migrate-target-node"
              value={migrateNode}
              onChange={(e) => setMigrateNode(e.target.value)}
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
            >
              <option value="">Auto-select best node</option>
              {readyNodes
                .filter((n) => n.node_id !== migrateTarget?.assigned_node)
                .map((n) => (
                  <option key={n.node_id} value={n.node_id}>
                    {n.node_id} ({n.active_sandboxes}/{n.max_sandboxes})
                  </option>
                ))}
            </select>
          </div>
        }
      />

      {/* Destroy Modal */}
      <ConfirmModal
        open={!!destroyTarget}
        onClose={() => setDestroyTarget(null)}
        onConfirm={() => {
          if (!destroyTarget) return;
          void runAction(destroyTarget.id, 'Sandbox destroyed', () =>
            api.deleteSandbox(destroyTarget.id, keepRemote),
          ).then(() => setDestroyTarget(null));
        }}
        title={`Destroy sandbox ${destroyTarget?.name ?? destroyTarget?.id ?? ''}?`}
        description="Permanently terminates this sandbox instance and cleans up worker storage."
        confirmLabel="Destroy"
        danger
        busy={busyId === destroyTarget?.id}
        extra={
          <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={keepRemote}
              onChange={(e) => setKeepRemote(e.target.checked)}
            />
            <span>Keep remote object-store backup (?keep_remote=true)</span>
          </label>
        }
      />
      {/* Bulk Destroy Modal */}
      <ConfirmModal
        open={bulkDestroyOpen}
        onClose={() => setBulkDestroyOpen(false)}
        onConfirm={() => {
          void runBulk(Array.from(selectedIds), 'Bulk Destroy', (id) =>
            api.deleteSandbox(id, false),
          ).then(() => setBulkDestroyOpen(false));
        }}
        title={`Destroy ${selectedIds.size} selected sandbox(es)?`}
        description="Permanently destroys all selected sandboxes and cleans up their worker storage."
        confirmLabel="Destroy Selected"
        danger
        busy={bulkBusy}
      />

      {/* Clean Terminated / Failed Modal */}
      <ConfirmModal
        open={cleanDeadOpen}
        onClose={() => setCleanDeadOpen(false)}
        onConfirm={() => {
          void runBulk(
            deadSandboxes.map((s) => s.id),
            'Clean Terminated / Failed',
            (id) => api.deleteSandbox(id, false),
          ).then(() => setCleanDeadOpen(false));
        }}
        title={`Purge ${deadSandboxes.length} terminated / failed sandbox(es)?`}
        description="Deletes every sandbox currently in Terminated or Failed state to keep the cluster list clean."
        confirmLabel="Clean All"
        danger
        busy={bulkBusy}
      />

      {/* Fork Sandbox Modal */}
      <ForkSandboxModal
        sandbox={forkTarget}
        onClose={() => setForkTarget(null)}
        onForked={(child) => navigate(`/sandboxes/${encodeURIComponent(child.id)}`)}
      />
    </div>
  );
}
