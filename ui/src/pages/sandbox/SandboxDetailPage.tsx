import React, { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRightLeft,
  Camera,
  Database,
  FolderOpen,
  GitFork,
  Globe,
  Info,
  KeyRound,
  Layers,
  Lock,
  Pause,
  Play,
  Plug,
  RefreshCw,
  Save,
  Square,
  Terminal,
  Trash2,
} from 'lucide-react';
import { ApiError, api, describeError, isAbortError } from '../../api/client';
import type { NodeRecord, SandboxInstance } from '../../api/types';
import { useI18n } from '../../state/i18n';
import { usePolling } from '../../state/polling';
import { useToast } from '../../state/toast';
import { SandboxStateBadge } from '../../components/StatusBadge';
import { ConfirmModal } from '../../components/SlideOver';
import { CopyButton } from '../../components/CopyButton';
import { ForkSandboxModal } from '../../components/ForkSandboxModal';
import { OverviewTab } from './OverviewTab';
import { ExecConsoleTab } from './ExecConsoleTab';
import { SessionsServicesTab } from './SessionsServicesTab';
import { FilesTab } from './FilesTab';
import { SqliteTab } from './SqliteTab';
import { KeychainTab } from './KeychainTab';
import { SnapshotsTab } from './SnapshotsTab';
import { NetworkTab } from './NetworkTab';
import { AccessMcpTab } from './AccessMcpTab';

type TabId =
  | 'overview'
  | 'exec'
  | 'sessions'
  | 'files'
  | 'sqlite'
  | 'keychain'
  | 'snapshots'
  | 'network'
  | 'access';

const TABS: { id: TabId; labelKey: string; icon: typeof Info }[] = [
  { id: 'overview', labelKey: 'sandbox.tab.overview', icon: Info },
  { id: 'exec', labelKey: 'sandbox.tab.console', icon: Terminal },
  { id: 'sessions', labelKey: 'sandbox.tab.sessions', icon: Layers },
  { id: 'files', labelKey: 'sandbox.tab.files', icon: FolderOpen },
  { id: 'sqlite', labelKey: 'sandbox.tab.sqlite', icon: Database },
  { id: 'keychain', labelKey: 'sandbox.tab.keychain', icon: KeyRound },
  { id: 'snapshots', labelKey: 'sandbox.tab.snapshots', icon: Camera },
  { id: 'network', labelKey: 'sandbox.tab.network', icon: Globe },
  { id: 'access', labelKey: 'sandbox.tab.access', icon: Plug },
];

export function SandboxDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { t } = useI18n();
  const { tick, markUpdated, triggerRefresh, reportReachabilityFailure, reportReachabilitySuccess } =
    usePolling();
  const { pushError, pushSuccess } = useToast();

  const [sandbox, setSandbox] = useState<SandboxInstance | null>(null);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [tab, setTab] = useState<TabId>('overview');
  const [busy, setBusy] = useState(false);

  const [migrateOpen, setMigrateOpen] = useState(false);
  const [migrateNode, setMigrateNode] = useState('');
  const [forkOpen, setForkOpen] = useState(false);
  const [destroyOpen, setDestroyOpen] = useState(false);
  const [keepRemote, setKeepRemote] = useState(false);

  const tabRefs = useRef<Partial<Record<TabId, HTMLButtonElement | null>>>({});
  const refreshAbortRef = useRef<AbortController | null>(null);

  const refreshNow = async () => {
    if (!id) return;
    refreshAbortRef.current?.abort();
    const ac = new AbortController();
    refreshAbortRef.current = ac;
    try {
      const s = await api.getSandbox(id, ac.signal);
      if (ac.signal.aborted) return;
      setSandbox(s);
      setNotFound(false);
      setLoadError(null);
      markUpdated();
      reportReachabilitySuccess();
    } catch (err) {
      if (ac.signal.aborted || isAbortError(err)) return;
      if (err instanceof ApiError && err.status === 404) {
        setNotFound(true);
        setSandbox(null);
      } else {
        setLoadError(describeError(err));
        reportReachabilityFailure(err);
        pushError('Failed to refresh sandbox', err, 'sandbox-detail-error');
      }
    }
  };

  // Reset workbench state cleanly when navigating between different sandboxes
  useEffect(() => {
    setSandbox(null);
    setNotFound(false);
    setLoadError(null);
    setLoading(true);
    setMigrateOpen(false);
    setForkOpen(false);
    setDestroyOpen(false);
    return () => {
      refreshAbortRef.current?.abort();
    };
  }, [id]);

  // Lazy-fetch worker nodes only when Migrate modal is opened (avoids polling /v1/nodes every 10s)
  useEffect(() => {
    if (!migrateOpen) return;
    const ac = new AbortController();
    void api
      .listNodes(ac.signal)
      .then((nList) => {
        if (!ac.signal.aborted) setNodes(nList);
      })
      .catch(() => {
        // leave existing node list
      });
    return () => ac.abort();
  }, [migrateOpen]);

  useEffect(() => {
    if (!id) return;
    const ac = new AbortController();
    void api
      .getSandbox(id, ac.signal)
      .then((s) => {
        if (ac.signal.aborted) return;
        setSandbox(s);
        setNotFound(false);
        setLoadError(null);
        markUpdated();
        reportReachabilitySuccess();
      })
      .catch((err) => {
        if (ac.signal.aborted || isAbortError(err)) return;
        if (err instanceof ApiError && err.status === 404) {
          setNotFound(true);
          setSandbox(null);
        } else {
          setLoadError(describeError(err));
          reportReachabilityFailure(err);
          pushError('Failed to load sandbox', err, 'sandbox-detail-error');
        }
      })
      .finally(() => {
        if (!ac.signal.aborted) setLoading(false);
      });
    return () => ac.abort();
  }, [id, tick, markUpdated, pushError, reportReachabilityFailure, reportReachabilitySuccess]);

  const runAction = async (
    label: string,
    fn: () => Promise<unknown>,
    redirectAfter = false,
  ): Promise<boolean> => {
    setBusy(true);
    try {
      await fn();
      pushSuccess(label, sandbox?.name ?? sandbox?.id);
      if (redirectAfter) {
        navigate('/sandboxes');
      } else {
        await refreshNow();
      }
      return true;
    } catch (err) {
      pushError(`${label} failed`, err);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % TABS.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + TABS.length) % TABS.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = TABS.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      const nextId = TABS[nextIdx].id;
      setTab(nextId);
      tabRefs.current[nextId]?.focus();
    }
  };

  if (loading && !sandbox && !loadError) {
    return (
      <div className="surface-card rounded-xl p-10 text-center text-xs text-slate-500">
        Loading sandbox workbench…
      </div>
    );
  }

  if (!sandbox && loadError) {
    return (
      <div role="alert" className="surface-card rounded-xl p-8 text-center text-xs space-y-3 border-rose-500/30">
        <AlertTriangle className="mx-auto h-7 w-7 text-rose-500" />
        <div className="text-sm font-semibold">Failed to load sandbox</div>
        <p className="text-slate-600 dark:text-slate-400 break-words max-w-md mx-auto">{loadError}</p>
        <div className="flex justify-center gap-2 pt-1">
          <button
            type="button"
            onClick={triggerRefresh}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 font-medium text-white hover:bg-emerald-500 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retry
          </button>
          <Link
            to="/sandboxes"
            className="rounded-lg border border-hairline px-3.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Back to Sandboxes
          </Link>
        </div>
      </div>
    );
  }

  if (!sandbox || notFound) {
    return (
      <div className="surface-card rounded-xl p-10 text-center text-xs text-slate-600 dark:text-slate-400 space-y-3">
        <div className="text-sm font-medium text-slate-800 dark:text-slate-200">
          Sandbox not found
        </div>
        <Link
          to="/sandboxes"
          className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 hover:underline font-medium"
        >
          ← Back to Sandboxes
        </Link>
      </div>
    );
  }

  const canWake =
    sandbox.state === 'created' ||
    sandbox.state === 'hibernated' ||
    sandbox.state === 'stopped' ||
    sandbox.state === 'failed';
  const isRunning = sandbox.state === 'running';
  const isTerminated = sandbox.state === 'terminated';
  const readyNodes = nodes.filter(
    (n) => n.state === 'ready' && n.node_id !== sandbox.assigned_node,
  );

  return (
    <div className="space-y-4">
      {loadError && (
        <div
          role="alert"
          className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-800 dark:text-amber-200 flex flex-wrap items-center justify-between gap-2"
        >
          <span className="inline-flex items-center gap-2 min-w-0">
            <AlertTriangle className="h-4 w-4 text-amber-500 shrink-0" />
            <span className="truncate">Showing last known state — {loadError}</span>
          </span>
          <button
            type="button"
            onClick={triggerRefresh}
            className="inline-flex items-center gap-1 rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-500 cursor-pointer"
          >
            <RefreshCw className="h-3 w-3" />
            Retry
          </button>
        </div>
      )}

      {/* Workbench Header */}
      <div className="surface-card rounded-xl p-3.5 sm:p-4 space-y-3 overflow-hidden">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <Link
                to="/sandboxes"
                className="rounded-lg border border-hairline p-1 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
                title="Back to sandboxes"
                aria-label="Back to sandboxes"
              >
                <ArrowLeft className="h-4 w-4" />
              </Link>
              <h2 className="font-mono text-base font-semibold tracking-tight break-all">
                {sandbox.name ?? sandbox.id}
              </h2>
              <SandboxStateBadge state={sandbox.state} />
              {sandbox.encrypted && (
                <span className="inline-flex items-center gap-1 rounded-full border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 text-[11px] font-medium text-indigo-700 dark:text-indigo-300 whitespace-nowrap">
                  <Lock className="h-3 w-3" /> Encrypted
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 sm:pl-8 font-mono text-[11px] text-slate-600 dark:text-slate-400">
              <span className="inline-flex items-center gap-1 break-all">
                id={sandbox.id}
                <CopyButton value={sandbox.id} />
              </span>
              <span>profile={sandbox.profile}</span>
              <span>
                node=
                {sandbox.assigned_node ? (
                  <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline">
                    {sandbox.assigned_node}
                  </Link>
                ) : (
                  'unassigned'
                )}
              </span>
              <span>epoch=#{sandbox.lease_epoch}</span>
              {sandbox.sync_revision !== null && sandbox.sync_revision !== undefined && (
                <span>rev={sandbox.sync_revision}</span>
              )}
              {sandbox.forked_from && (
                <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
                  <GitFork className="h-3 w-3" />
                  forked_from=
                  <Link
                    to={`/sandboxes/${encodeURIComponent(sandbox.forked_from)}`}
                    className="hover:underline"
                  >
                    {sandbox.forked_from}
                  </Link>
                  {sandbox.forked_from_snapshot ? `@${sandbox.forked_from_snapshot}` : ''}
                </span>
              )}
            </div>
          </div>

          {/* Lifecycle Buttons */}
          <div className="flex flex-wrap items-center gap-1.5 text-xs shrink-0">
            {canWake && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void runAction('Sandbox started', () => api.startSandbox(sandbox.id))}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
              >
                <Play className="h-3.5 w-3.5" />
                Start / Wake
              </button>
            )}
            {isRunning && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void runAction('Checkpoint completed', () => api.checkpointSandbox(sandbox.id))
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg border border-hairline px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
                >
                  <Save className="h-3.5 w-3.5 text-sky-500" />
                  Checkpoint
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void runAction('Sandbox hibernated', () =>
                      api.shutdownSandbox(sandbox.id, { mode: 'hibernate' }),
                    )
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg border border-hairline px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
                >
                  <Pause className="h-3.5 w-3.5 text-indigo-400" />
                  Hibernate
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void runAction('Sandbox stopped', () =>
                      api.shutdownSandbox(sandbox.id, { mode: 'stop' }),
                    )
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg border border-hairline px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
                >
                  <Square className="h-3.5 w-3.5 text-amber-500" />
                  Stop
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setMigrateNode('');
                    setMigrateOpen(true);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-hairline px-2.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
                >
                  <ArrowRightLeft className="h-3.5 w-3.5 text-cyan-500" />
                  Migrate
                </button>
              </>
            )}
            {!isTerminated && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => setForkOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 font-medium text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer"
                >
                  <GitFork className="h-3.5 w-3.5" />
                  {t('sandbox.fork')}
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setKeepRemote(false);
                    setDestroyOpen(true);
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 font-medium text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 disabled:opacity-50 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Destroy
                </button>
              </>
            )}
          </div>
        </div>

        {/* 9 Workbench Tabs with full ARIA tablist & Left/Right arrow navigation */}
        <div
          role="tablist"
          aria-label="Sandbox workbench sections"
          className="flex flex-wrap items-center gap-1 border-t border-hairline pt-3"
        >
          {TABS.map(({ id: tid, labelKey, icon: Icon }, idx) => (
            <button
              key={tid}
              ref={(el) => {
                tabRefs.current[tid] = el;
              }}
              id={`wb-tab-${tid}`}
              role="tab"
              aria-selected={tab === tid}
              aria-controls={`wb-panel-${tid}`}
              tabIndex={tab === tid ? 0 : -1}
              type="button"
              onClick={() => setTab(tid)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors shrink-0 ${
                tab === tid
                  ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 border border-transparent'
              }`}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" />
              {t(labelKey)}
            </button>
          ))}
        </div>
      </div>

      {/* Active Tab Panel */}
      <div id={`wb-panel-${tab}`} role="tabpanel" aria-labelledby={`wb-tab-${tab}`}>
        {tab === 'overview' && <OverviewTab sandbox={sandbox} onUpdated={refreshNow} />}
        {tab === 'exec' && <ExecConsoleTab sandboxId={sandbox.id} onExecFinished={refreshNow} />}
        {tab === 'sessions' && <SessionsServicesTab sandboxId={sandbox.id} />}
        {tab === 'files' && <FilesTab sandboxId={sandbox.id} />}
        {tab === 'sqlite' && <SqliteTab sandboxId={sandbox.id} />}
        {tab === 'keychain' && <KeychainTab sandboxId={sandbox.id} />}
        {tab === 'snapshots' && <SnapshotsTab sandboxId={sandbox.id} onMutated={refreshNow} />}
        {tab === 'network' && <NetworkTab sandbox={sandbox} />}
        {tab === 'access' && <AccessMcpTab sandbox={sandbox} />}
      </div>

      {/* Fork Modal */}
      <ForkSandboxModal
        sandbox={forkOpen ? sandbox : null}
        onClose={() => setForkOpen(false)}
        onForked={(child) => navigate(`/sandboxes/${encodeURIComponent(child.id)}`)}
      />

      {/* Migrate Modal */}
      <ConfirmModal
        open={migrateOpen}
        onClose={() => setMigrateOpen(false)}
        onConfirm={() => {
          void runAction('Sandbox migrated', () =>
            api.migrateSandbox(sandbox.id, migrateNode || undefined),
          ).then((ok) => {
            if (ok) setMigrateOpen(false);
          });
        }}
        title="Migrate Sandbox to Another Worker"
        description="Checkpoints local state, advances the lease fencing epoch, and wakes on the destination node."
        confirmLabel="Migrate"
        busy={busy}
        extra={
          <div className="text-xs">
            <label htmlFor="wb-migrate-node" className="block font-medium mb-1">
              Target Node
            </label>
            <select
              id="wb-migrate-node"
              value={migrateNode}
              onChange={(e) => setMigrateNode(e.target.value)}
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
            >
              <option value="">Auto-select eligible node</option>
              {readyNodes.map((n) => (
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
        open={destroyOpen}
        onClose={() => setDestroyOpen(false)}
        onConfirm={() => {
          void runAction(
            'Sandbox destroyed',
            () => api.deleteSandbox(sandbox.id, keepRemote),
            true,
          );
        }}
        title={`Destroy sandbox "${sandbox.name ?? sandbox.id}"?`}
        description="Terminates active processes and removes worker state for this sandbox."
        confirmLabel="Destroy Sandbox"
        danger
        busy={busy}
        extra={
          <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={keepRemote}
              onChange={(e) => setKeepRemote(e.target.checked)}
            />
            <span>Keep remote object-store data (?keep_remote=true)</span>
          </label>
        }
      />
    </div>
  );
}
