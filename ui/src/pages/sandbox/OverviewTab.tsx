import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, Check, Clock, Cpu, HardDrive, RefreshCw, Skull } from 'lucide-react';
import { api, isAbortError } from '../../api/client';
import type { ActiveExecInfo, SandboxInstance } from '../../api/types';
import { useToast } from '../../state/toast';
import { CopyButton } from '../../components/CopyButton';
import { formatRelativeTime, formatTimestamp, shortDigest } from '../../utils/format';

export function OverviewTab({
  sandbox,
  onUpdated,
}: {
  sandbox: SandboxInstance;
  onUpdated: () => Promise<void>;
}) {
  const { pushError, pushSuccess } = useToast();
  const [execs, setExecs] = useState<ActiveExecInfo[]>([]);
  const [loadingExecs, setLoadingExecs] = useState(false);
  const [killingId, setKillingId] = useState<string | null>(null);
  const [ttlInput, setTtlInput] = useState(String(sandbox.idle_ttl_secs));
  const [savingTtl, setSavingTtl] = useState(false);

  useEffect(() => {
    setTtlInput(String(sandbox.idle_ttl_secs));
  }, [sandbox.idle_ttl_secs]);

  const loadExecs = async (signal?: AbortSignal) => {
    if (sandbox.state !== 'running') {
      setExecs([]);
      return;
    }
    setLoadingExecs(true);
    try {
      const list = await api.listExecs(sandbox.id, signal);
      if (!signal?.aborted) setExecs(list);
    } catch (err) {
      if (!signal?.aborted && !isAbortError(err)) setExecs([]);
    } finally {
      if (!signal?.aborted) setLoadingExecs(false);
    }
  };

  useEffect(() => {
    const ac = new AbortController();
    void loadExecs(ac.signal);
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sandbox.id, sandbox.state]);

  const handleSaveTtl = async () => {
    const val = Number(ttlInput);
    if (!Number.isFinite(val) || val < 0) {
      pushError('Invalid Idle TTL', 'Must be >= 0 seconds');
      return;
    }
    setSavingTtl(true);
    try {
      await api.updateSandbox(sandbox.id, Math.round(val));
      pushSuccess('Idle TTL updated', `${Math.round(val)}s`);
      await onUpdated();
    } catch (err) {
      pushError('Failed to update Idle TTL', err);
    } finally {
      setSavingTtl(false);
    }
  };

  const handleKill = async (execId: string) => {
    setKillingId(execId);
    try {
      await api.killExec(sandbox.id, execId);
      pushSuccess('Kill signal sent', execId);
      await loadExecs();
    } catch (err) {
      pushError('Kill exec failed', err);
    } finally {
      setKillingId(null);
    }
  };

  const envEntries = Object.entries(sandbox.env ?? {});
  const selectorEntries = Object.entries(sandbox.node_selector ?? {});

  return (
    <div className="space-y-4">
      {sandbox.last_error && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2.5"
        >
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <div className="min-w-0">
            <div className="font-semibold">Last Error</div>
            <div className="mt-0.5 font-mono break-all">{sandbox.last_error}</div>
          </div>
        </div>
      )}

      {/* Metadata Cards */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="surface-card rounded-xl p-4 space-y-2.5 text-xs">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400">
            Runtime Identity &amp; Lease Fencing
          </h3>
          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-y-2 gap-x-4 font-mono text-[11px]">
            <dt className="text-slate-500 dark:text-slate-400">Orchestrator ID</dt>
            <dd className="flex items-center gap-1 break-all">
              {sandbox.id}
              <CopyButton value={sandbox.id} />
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">Core rsandbox ID</dt>
            <dd className="flex items-center gap-1 break-all">
              {sandbox.rsandbox_id ?? '—'}
              {sandbox.rsandbox_id && <CopyButton value={sandbox.rsandbox_id} />}
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">Profile</dt>
            <dd>
              <Link
                to="/profiles"
                className="text-emerald-700 dark:text-emerald-400 hover:underline font-medium"
              >
                {sandbox.profile}
              </Link>
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">SandboxType</dt>
            <dd>{sandbox.sandbox_type ?? '—'}</dd>
            <dt className="text-slate-500 dark:text-slate-400">Assigned / Last Node</dt>
            <dd>
              {sandbox.assigned_node ? (
                <Link to="/nodes" className="text-sky-700 dark:text-sky-400 hover:underline">
                  {sandbox.assigned_node}
                </Link>
              ) : (
                '—'
              )}
              {sandbox.last_node && sandbox.last_node !== sandbox.assigned_node
                ? ` (prev: ${sandbox.last_node})`
                : ''}
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">Lease Epoch</dt>
            <dd>#{sandbox.lease_epoch}</dd>
            <dt className="text-slate-500 dark:text-slate-400">Sync Strategy / Rev</dt>
            <dd>
              {sandbox.sync_strategy}
              {sandbox.sync_revision !== null && sandbox.sync_revision !== undefined
                ? ` · rev ${sandbox.sync_revision}`
                : ''}
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">Pinned Image Digest</dt>
            <dd className="flex items-center gap-1">
              {sandbox.image_digest ? (
                <>
                  {shortDigest(sandbox.image_digest, 14)}
                  <CopyButton value={sandbox.image_digest} />
                </>
              ) : (
                '—'
              )}
            </dd>
            <dt className="text-slate-500 dark:text-slate-400">Created</dt>
            <dd>{formatTimestamp(sandbox.created_at)}</dd>
            <dt className="text-slate-500 dark:text-slate-400">Last Active</dt>
            <dd>{formatRelativeTime(sandbox.last_active_at)}</dd>
          </dl>
        </div>

        {/* Inline Idle TTL + Active Execs */}
        <div className="space-y-4">
          <div className="surface-card rounded-xl p-4 space-y-2.5 text-xs">
            <label
              htmlFor="sandbox-idle-ttl"
              className="text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 flex items-center gap-1.5"
            >
              <Clock className="h-3.5 w-3.5" /> Idle Auto-Hibernation TTL
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <input
                id="sandbox-idle-ttl"
                type="number"
                min={0}
                value={ttlInput}
                onChange={(e) => setTtlInput(e.target.value)}
                className="w-32 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs"
              />
              <span className="text-slate-600 dark:text-slate-400">
                seconds (0 disables auto-hibernate)
              </span>
              <button
                type="button"
                disabled={savingTtl || ttlInput === String(sandbox.idle_ttl_secs)}
                onClick={() => void handleSaveTtl()}
                className="ml-auto inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-40 cursor-pointer"
              >
                <Check className="h-3.5 w-3.5" />
                Save
              </button>
            </div>
          </div>

          <div className="surface-card rounded-xl p-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between">
              <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 flex items-center gap-1.5">
                <Cpu className="h-3.5 w-3.5" /> Active Executions ({execs.length})
              </h3>
              <button
                type="button"
                onClick={() => void loadExecs()}
                className="inline-flex items-center gap-1 text-[11px] text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <RefreshCw className={`h-3 w-3 ${loadingExecs ? 'animate-spin' : ''}`} />
                Refresh
              </button>
            </div>
            {execs.length === 0 ? (
              <div className="py-3 text-center text-slate-500 dark:text-slate-400">
                No active in-flight commands.
              </div>
            ) : (
              <div className="space-y-1.5">
                {execs.map((ex) => (
                  <div
                    key={ex.exec_id}
                    className="surface-subtle rounded-lg px-3 py-2 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0 font-mono text-[11px]">
                      <div className="truncate font-semibold">{ex.command.join(' ')}</div>
                      <div className="text-slate-500 dark:text-slate-400">
                        {ex.exec_id} · started {formatRelativeTime(ex.started_at)}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={killingId === ex.exec_id}
                      onClick={() => void handleKill(ex.exec_id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 disabled:opacity-40 cursor-pointer shrink-0"
                    >
                      <Skull className="h-3 w-3" />
                      Kill
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Mounts & Environment */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="surface-card rounded-xl p-4 space-y-2.5 text-xs">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 flex items-center gap-1.5">
            <HardDrive className="h-3.5 w-3.5" /> Data Mounts ({sandbox.mounts.length})
          </h3>
          {sandbox.mounts.length === 0 ? (
            <div className="text-slate-500 dark:text-slate-400">
              No extra data mounts configured.
            </div>
          ) : (
            <div className="space-y-1.5">
              {sandbox.mounts.map((m) => (
                <div
                  key={`${m.name}-${m.source}`}
                  className="surface-subtle rounded-lg px-3 py-2 font-mono text-[11px] flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <span className="font-semibold">{m.name}</span>{' '}
                    <span className="text-slate-500 dark:text-slate-400">({m.kind})</span>
                    <div className="text-slate-600 dark:text-slate-400 break-all">
                      {m.source} → {m.target ?? `/data/${m.name}`}
                    </div>
                  </div>
                  <div className="flex gap-1">
                    <span className="rounded bg-slate-200 dark:bg-slate-800 px-1.5 py-0.5 text-[10px]">
                      {m.mode ?? (m.kind === 'object_store_rw' ? 'rw' : 'ro')}
                    </span>
                    {m.allow_exec && (
                      <span className="rounded bg-amber-500/15 text-amber-700 dark:text-amber-400 px-1.5 py-0.5 text-[10px]">
                        exec
                      </span>
                    )}
                    {m.plaintext && (
                      <span className="rounded bg-slate-500/15 text-slate-600 dark:text-slate-400 px-1.5 py-0.5 text-[10px]">
                        plaintext
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="surface-card rounded-xl p-4 space-y-3 text-xs">
          <div>
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 mb-2">
              Environment Overrides ({envEntries.length})
            </h3>
            {envEntries.length === 0 ? (
              <div className="text-slate-500 dark:text-slate-400">
                No instance-level env overrides.
              </div>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {envEntries.map(([k, v]) => (
                  <span
                    key={k}
                    className="rounded border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2 py-0.5 font-mono text-[11px] break-all"
                  >
                    {k}={v}
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="pt-2 border-t border-hairline">
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-400 mb-2">
              Node Selectors ({selectorEntries.length})
            </h3>
            {selectorEntries.length === 0 ? (
              <div className="text-slate-500 dark:text-slate-400">Any eligible Ready worker.</div>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {selectorEntries.map(([k, v]) => (
                  <span
                    key={k}
                    className="rounded border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2 py-0.5 font-mono text-[11px]"
                  >
                    {k}={v}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
