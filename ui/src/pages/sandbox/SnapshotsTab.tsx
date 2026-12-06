import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Camera,
  History,
  Plus,
  RefreshCw,
  RotateCcw,
  Trash2,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../../api/client';
import type { SnapshotMeta } from '../../api/types';
import { useToast } from '../../state/toast';
import { ConfirmModal } from '../../components/SlideOver';
import { formatBytes, formatRelativeTime, formatTimestamp } from '../../utils/format';

export function SnapshotsTab({
  sandboxId,
  onMutated,
}: {
  sandboxId: string;
  onMutated: () => Promise<void>;
}) {
  const { pushError, pushSuccess } = useToast();

  const [snapshots, setSnapshots] = useState<SnapshotMeta[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [newName, setNewName] = useState('');
  const [creating, setCreating] = useState(false);

  const [restoreTarget, setRestoreTarget] = useState<SnapshotMeta | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SnapshotMeta | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      try {
        const res = await api.listSnapshots(sandboxId, true, signal);
        if (signal?.aborted) return;
        setSnapshots(res.snapshots ?? []);
        setLoadError(null);
      } catch (err) {
        if (signal?.aborted || isAbortError(err)) return;
        setLoadError(describeError(err));
        pushError('Failed to load snapshots', err);
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [sandboxId, pushError],
  );

  useEffect(() => {
    const ac = new AbortController();
    void load(ac.signal);
    return () => ac.abort();
  }, [load]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newName.trim();
    if (!trimmed) return;
    setCreating(true);
    try {
      const meta = await api.createSnapshot(sandboxId, trimmed);
      pushSuccess(
        'Snapshot created',
        `${meta.name} (${meta.file_count} files, ${formatBytes(meta.total_bytes)})`,
      );
      setNewName('');
      await load();
      await onMutated();
    } catch (err) {
      pushError('Create snapshot failed', err);
    } finally {
      setCreating(false);
    }
  };

  const handleRestore = async (snap: SnapshotMeta) => {
    setBusy(true);
    try {
      await api.restoreSnapshot(sandboxId, snap.name);
      pushSuccess('Snapshot restored', `Workspace rolled back to '${snap.name}'.`);
      setRestoreTarget(null);
      await load();
      await onMutated();
    } catch (err) {
      pushError('Restore snapshot failed', err);
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (snap: SnapshotMeta) => {
    setBusy(true);
    try {
      await api.deleteSnapshot(sandboxId, snap.name);
      pushSuccess('Snapshot deleted', `Snapshot '${snap.name}' removed.`);
      setDeleteTarget(null);
      await load();
      await onMutated();
    } catch (err) {
      pushError('Delete snapshot failed', err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      {/* Create Snapshot Bar */}
      <form
        onSubmit={(e) => void handleCreate(e)}
        className="surface-card rounded-xl p-4 flex flex-wrap items-end justify-between gap-3"
      >
        <div className="flex-1 min-w-[220px] space-y-1">
          <label htmlFor="new-snap-name" className="block font-semibold text-slate-700 dark:text-slate-200">
            Create Point-in-Time Snapshot
          </label>
          <p className="text-[11px] text-slate-500">
            Captures the sandbox&apos;s current <code>/workspace</code> state (encrypted at rest for
            encrypted sandboxes) so you can roll back cleanly at any time.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            id="new-snap-name"
            type="text"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
            placeholder="e.g. before-migration"
            className="w-52 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono text-xs focus:border-emerald-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={creating || !newName.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            {creating ? 'Creating…' : 'Create Snapshot'}
          </button>
          <button
            type="button"
            onClick={() => void load()}
            className="rounded-lg border border-hairline p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            title="Refresh snapshots"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </form>

      {loadError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-rose-700 dark:text-rose-300 flex items-center justify-between gap-2"
        >
          <span className="inline-flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            {loadError}
          </span>
          <button
            type="button"
            onClick={() => void load()}
            className="rounded bg-rose-600 px-2.5 py-1 text-white hover:bg-rose-500 cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}

      {/* Snapshots Table */}
      <div className="surface-card rounded-xl overflow-hidden">
        {loading && snapshots.length === 0 ? (
          <div className="p-8 text-center text-slate-500">Loading snapshots…</div>
        ) : snapshots.length === 0 ? (
          <div className="p-10 text-center text-slate-500 space-y-2">
            <Camera className="mx-auto h-7 w-7 text-slate-400" />
            <div className="font-medium text-slate-700 dark:text-slate-300">
              No snapshots created yet
            </div>
            <p className="text-[11px]">
              Enter a snapshot name above (alphanumeric, <code>-</code>, <code>_</code>) to save a
              checkpoint of <code>/workspace</code>.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-500">
                  <th className="py-2.5 pl-4 pr-3 font-medium">Snapshot Name</th>
                  <th className="py-2.5 pr-3 font-medium">Files</th>
                  <th className="py-2.5 pr-3 font-medium">Total Size</th>
                  <th className="py-2.5 pr-3 font-medium">Created</th>
                  <th className="py-2.5 pr-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                {snapshots.map((snap) => (
                  <tr key={snap.name} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <td className="py-2.5 pl-4 pr-3 font-mono font-semibold flex items-center gap-1.5">
                      <History className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                      {snap.name}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-slate-300">
                      {snap.file_count}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-slate-300">
                      {formatBytes(snap.total_bytes)}
                    </td>
                    <td
                      className="py-2.5 pr-3 font-mono text-slate-500 whitespace-nowrap"
                      title={formatTimestamp(snap.created_at)}
                    >
                      {formatRelativeTime(snap.created_at)}
                    </td>
                    <td className="py-2.5 pr-4 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => setRestoreTarget(snap)}
                          className="inline-flex items-center gap-1 rounded-md border border-sky-500/30 bg-sky-500/10 px-2.5 py-1 text-[11px] font-medium text-sky-700 dark:text-sky-300 hover:bg-sky-500/20 cursor-pointer"
                        >
                          <RotateCcw className="h-3 w-3" /> Restore
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(snap)}
                          className="rounded-md p-1.5 text-slate-400 hover:bg-rose-500/10 hover:text-rose-500 cursor-pointer"
                          title={`Delete snapshot ${snap.name}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <ConfirmModal
        open={!!restoreTarget}
        onClose={() => setRestoreTarget(null)}
        onConfirm={() => restoreTarget && void handleRestore(restoreTarget)}
        title={`Restore snapshot "${restoreTarget?.name ?? ''}"?`}
        description="Replaces the sandbox's current /workspace files with the contents saved in this snapshot. Unsaved workspace changes since the snapshot will be overwritten."
        confirmLabel="Restore Snapshot"
        danger
        busy={busy}
      />

      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete snapshot "${deleteTarget?.name ?? ''}"?`}
        description="Permanently removes this snapshot from local and object-store storage."
        confirmLabel="Delete Snapshot"
        danger
        busy={busy}
      />
    </div>
  );
}
