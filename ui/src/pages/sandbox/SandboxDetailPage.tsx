import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  AlertTriangle, ArrowLeft, ArrowRightLeft, Camera, Database, FolderOpen, GitFork, Globe,
  Info, KeyRound, Layers, Lock, Pause, Play, Plug, RefreshCw, Save, Square, Terminal, Trash2,
} from 'lucide-react';
import { ApiError, api, describeError, isAbortError } from '../../api/client';
import type { NodeRecord, SandboxInstance } from '../../api/types';
import { useAuth } from '../../state/auth';
import { useI18n } from '../../state/i18n';
import { usePolling } from '../../state/polling';
import { useToast } from '../../state/toast';
import { SandboxStateBadge } from '../../components/StatusBadge';
import { ConfirmModal } from '../../components/SlideOver';
import { CopyButton } from '../../components/CopyButton';
import { ErrorBoundary } from '../../components/ErrorBoundary';
import { ForkSandboxModal } from '../../components/ForkSandboxModal';
import { Badge, Btn, Card, CheckBox, ErrorBanner, Field, Select } from '../../components/ui';
import { OverviewTab } from './OverviewTab';
import { ExecConsoleTab } from './ExecConsoleTab';
import { SessionsServicesTab } from './SessionsServicesTab';
import { FilesTab } from './FilesTab';
import { SqliteTab } from './SqliteTab';
import { KeychainTab } from './KeychainTab';
import { SnapshotsTab } from './SnapshotsTab';
import { NetworkTab } from './NetworkTab';
import { AccessMcpTab } from './AccessMcpTab';

type TabId = 'overview' | 'exec' | 'sessions' | 'files' | 'sqlite' | 'keychain' | 'snapshots' | 'network' | 'access';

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
  const { isAdmin } = useAuth();
  const { t } = useI18n();
  const { tick, markUpdated, triggerRefresh, reportReachabilityFailure, reportReachabilitySuccess } = usePolling();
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
  const abortRef = useRef<AbortController | null>(null);

  const fetchSandbox = useCallback(async (isInitial = false) => {
    if (!id) return;
    abortRef.current?.abort();
    const ac = (abortRef.current = new AbortController());
    try {
      const s = await api.getSandbox(id, ac.signal);
      if (ac.signal.aborted) return;
      setSandbox(s); setNotFound(false); setLoadError(null);
      markUpdated(); reportReachabilitySuccess();
    } catch (err) {
      if (ac.signal.aborted || isAbortError(err)) return;
      if (err instanceof ApiError && err.status === 404) { setNotFound(true); setSandbox(null); }
      else {
        setLoadError(describeError(err));
        reportReachabilityFailure(err);
        pushError(isInitial ? 'Failed to load sandbox' : 'Failed to refresh sandbox', err, 'sandbox-detail-error');
      }
    } finally {
      if (!ac.signal.aborted) setLoading(false);
    }
  }, [id, markUpdated, pushError, reportReachabilityFailure, reportReachabilitySuccess]);

  useEffect(() => {
    setSandbox(null); setNotFound(false); setLoadError(null); setLoading(true);
    setMigrateOpen(false); setForkOpen(false); setDestroyOpen(false);
    return () => abortRef.current?.abort();
  }, [id]);

  useEffect(() => { void fetchSandbox(true); }, [fetchSandbox, tick]);

  useEffect(() => {
    if (!migrateOpen) return;
    const ac = new AbortController();
    void api.listNodes(ac.signal).then((l) => { if (!ac.signal.aborted) setNodes(l); }).catch(() => {});
    return () => ac.abort();
  }, [migrateOpen]);

  const runAction = async (label: string, fn: () => Promise<unknown>, redirectAfter = false): Promise<boolean> => {
    setBusy(true);
    try {
      await fn();
      pushSuccess(label, sandbox?.name ?? sandbox?.id);
      if (redirectAfter) navigate('/sandboxes'); else await fetchSandbox();
      return true;
    } catch (err) { pushError(`${label} failed`, err); return false; }
    finally { setBusy(false); }
  };

  const handleTabKeyDown = (e: React.KeyboardEvent, idx: number) => {
    const next = e.key === 'ArrowRight' ? (idx + 1) % TABS.length : e.key === 'ArrowLeft' ? (idx - 1 + TABS.length) % TABS.length : e.key === 'Home' ? 0 : e.key === 'End' ? TABS.length - 1 : null;
    if (next !== null) {
      e.preventDefault();
      const nextId = TABS[next].id;
      setTab(nextId);
      tabRefs.current[nextId]?.focus();
    }
  };

  if (loading && !sandbox && !loadError) return <Card className="p-10 text-center text-xs text-slate-500">Loading sandbox workbench…</Card>;

  if (!sandbox && loadError) {
    return (
      <Card role="alert" className="p-8 text-center text-xs space-y-3 border-rose-500/30">
        <AlertTriangle className="mx-auto h-7 w-7 text-rose-500" />
        <div className="text-sm font-semibold">Failed to load sandbox</div>
        <p className="text-slate-600 dark:text-slate-400 break-words max-w-md mx-auto">{loadError}</p>
        <div className="flex justify-center gap-2 pt-1">
          <Btn variant="primary" size="md" onClick={triggerRefresh}><RefreshCw className="h-3.5 w-3.5" /> Retry</Btn>
          <Link to="/sandboxes" className="rounded-lg border border-hairline px-3.5 py-1.5 font-medium hover:bg-slate-100 dark:hover:bg-slate-800">Back to Sandboxes</Link>
        </div>
      </Card>
    );
  }

  if (!sandbox || notFound) {
    return (
      <Card className="p-10 text-center text-xs text-slate-600 dark:text-slate-400 space-y-3">
        <div className="text-sm font-medium text-slate-800 dark:text-slate-200">Sandbox not found</div>
        <Link to="/sandboxes" className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400 hover:underline font-medium">← Back to Sandboxes</Link>
      </Card>
    );
  }

  const canWake = ['created', 'hibernated', 'stopped', 'failed'].includes(sandbox.state);
  const isRunning = sandbox.state === 'running';
  const isTerminated = sandbox.state === 'terminated';
  const readyNodes = nodes.filter((n) => n.state === 'ready' && n.node_id !== sandbox.assigned_node);

  return (
    <div className="space-y-4">
      {loadError && <ErrorBanner tone="amber" message={`Showing last known state — ${loadError}`} onRetry={triggerRefresh} />}

      <Card className="p-3.5 sm:p-4 space-y-3 overflow-hidden">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-start lg:justify-between">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <Link to="/sandboxes" className="rounded-lg border border-hairline p-1 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0" title="Back to sandboxes" aria-label="Back to sandboxes">
                <ArrowLeft className="h-4 w-4" />
              </Link>
              <h2 className="font-mono text-base font-semibold tracking-tight break-all">{sandbox.name ?? sandbox.id}</h2>
              <SandboxStateBadge state={sandbox.state} />
              {sandbox.encrypted && <Badge pill tone="indigo"><Lock className="h-3 w-3" /> Encrypted</Badge>}
            </div>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 sm:pl-8 font-mono text-[11px] text-slate-600 dark:text-slate-400">
              <span className="inline-flex items-center gap-1 break-all">id={sandbox.id}<CopyButton value={sandbox.id} /></span>
              <span>profile={sandbox.profile}</span>
              <span>node={sandbox.assigned_node ? <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline">{sandbox.assigned_node}</Link> : 'unassigned'}</span>
              <span>epoch=#{sandbox.lease_epoch}</span>
              {sandbox.sync_revision != null && <span>rev={sandbox.sync_revision}</span>}
              {sandbox.forked_from && (
                <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
                  <GitFork className="h-3 w-3" /> forked_from=
                  <Link to={`/sandboxes/${encodeURIComponent(sandbox.forked_from)}`} className="hover:underline">{sandbox.forked_from}</Link>
                  {sandbox.forked_from_snapshot ? `@${sandbox.forked_from_snapshot}` : ''}
                </span>
              )}
            </div>
          </div>

          {isAdmin && (
            <div className="flex flex-wrap items-center gap-1.5 text-xs shrink-0">
              {canWake && <Btn variant="primary" disabled={busy} onClick={() => void runAction('Sandbox started', () => api.startSandbox(sandbox.id))}><Play className="h-3.5 w-3.5" /> Start / Wake</Btn>}
              {isRunning && (
                <>
                  <Btn disabled={busy} onClick={() => void runAction('Checkpoint completed', () => api.checkpointSandbox(sandbox.id))}><Save className="h-3.5 w-3.5 text-sky-500" /> Checkpoint</Btn>
                  <Btn disabled={busy} onClick={() => void runAction('Sandbox hibernated', () => api.shutdownSandbox(sandbox.id, { mode: 'hibernate' }))}><Pause className="h-3.5 w-3.5 text-indigo-400" /> Hibernate</Btn>
                  <Btn disabled={busy} onClick={() => void runAction('Sandbox stopped', () => api.shutdownSandbox(sandbox.id, { mode: 'stop' }))}><Square className="h-3.5 w-3.5 text-amber-500" /> Stop</Btn>
                  <Btn disabled={busy} onClick={() => { setMigrateNode(''); setMigrateOpen(true); }}><ArrowRightLeft className="h-3.5 w-3.5 text-cyan-500" /> Migrate</Btn>
                </>
              )}
              {!isTerminated && (
                <>
                  <Btn variant="emeraldSoft" disabled={busy} onClick={() => setForkOpen(true)}><GitFork className="h-3.5 w-3.5" /> {t('sandbox.fork')}</Btn>
                  <Btn variant="dangerSoft" disabled={busy} onClick={() => { setKeepRemote(false); setDestroyOpen(true); }}><Trash2 className="h-3.5 w-3.5" /> Destroy</Btn>
                </>
              )}
            </div>
          )}
        </div>

        <div role="tablist" aria-label="Sandbox workbench sections" className="flex flex-wrap items-center gap-1 border-t border-hairline pt-3">
          {TABS.map(({ id: tid, labelKey, icon: Icon }, idx) => (
            <button
              key={tid} ref={(el) => { tabRefs.current[tid] = el; }} id={`wb-tab-${tid}`} role="tab"
              aria-selected={tab === tid} aria-controls={`wb-panel-${tid}`} tabIndex={tab === tid ? 0 : -1} type="button"
              onClick={() => setTab(tid)} onKeyDown={(e) => handleTabKeyDown(e, idx)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium whitespace-nowrap cursor-pointer transition-colors shrink-0 border ${tab === tid ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/25' : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 border-transparent'}`}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" /> {t(labelKey)}
            </button>
          ))}
        </div>
      </Card>

      <div key={sandbox.id} id={`wb-panel-${tab}`} role="tabpanel" aria-labelledby={`wb-tab-${tab}`}>
        <ErrorBoundary resetKey={`${sandbox.id}:${tab}`}>
          {tab === 'overview' && <OverviewTab sandbox={sandbox} onUpdated={fetchSandbox} />}
          {tab === 'exec' && (isAdmin ? <ExecConsoleTab sandboxId={sandbox.id} onExecFinished={fetchSandbox} /> : <Card className="p-8 text-center text-xs text-slate-600 dark:text-slate-400">{t('role.execAdminOnly')}</Card>)}
          {tab === 'sessions' && <SessionsServicesTab sandboxId={sandbox.id} />}
          {tab === 'files' && <FilesTab sandboxId={sandbox.id} />}
          {tab === 'sqlite' && <SqliteTab sandboxId={sandbox.id} />}
          {tab === 'keychain' && (isAdmin ? <KeychainTab sandboxId={sandbox.id} /> : <Card className="p-8 text-center text-xs text-slate-600 dark:text-slate-400">{t('role.keychainAdminOnly')}</Card>)}
          {tab === 'snapshots' && <SnapshotsTab sandboxId={sandbox.id} onMutated={fetchSandbox} />}
          {tab === 'network' && <NetworkTab sandbox={sandbox} />}
          {tab === 'access' && <AccessMcpTab sandbox={sandbox} />}
        </ErrorBoundary>
      </div>

      <ForkSandboxModal sandbox={forkOpen ? sandbox : null} onClose={() => setForkOpen(false)} onForked={(child) => navigate(`/sandboxes/${encodeURIComponent(child.id)}`)} />

      <ConfirmModal
        open={migrateOpen} onClose={() => setMigrateOpen(false)}
        onConfirm={() => void runAction('Sandbox migrated', () => api.migrateSandbox(sandbox.id, migrateNode || undefined)).then((ok) => { if (ok) setMigrateOpen(false); })}
        title="Migrate Sandbox to Another Worker"
        description="Checkpoints local state, advances the lease fencing epoch, and wakes on the destination node."
        confirmLabel="Migrate" busy={busy}
        extra={
          <Field label="Target Node" htmlFor="wb-migrate-node">
            <Select id="wb-migrate-node" mono value={migrateNode} onChange={(e) => setMigrateNode(e.target.value)}>
              <option value="">Auto-select eligible node</option>
              {readyNodes.map((n) => <option key={n.node_id} value={n.node_id}>{n.node_id} ({n.active_sandboxes}/{n.max_sandboxes})</option>)}
            </Select>
          </Field>
        }
      />

      <ConfirmModal
        open={destroyOpen} onClose={() => setDestroyOpen(false)}
        onConfirm={() => void runAction('Sandbox destroyed', () => api.deleteSandbox(sandbox.id, keepRemote), true)}
        title={`Destroy sandbox "${sandbox.name ?? sandbox.id}"?`}
        description="Terminates active processes and removes worker state for this sandbox."
        confirmLabel="Destroy Sandbox" danger busy={busy}
        extra={<CheckBox checked={keepRemote} onChange={setKeepRemote} label="Keep remote object-store data (?keep_remote=true)" className="text-slate-600 dark:text-slate-300" />}
      />
    </div>
  );
}
