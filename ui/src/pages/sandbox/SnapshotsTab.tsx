import React, { useState } from 'react';
import { Camera, History, Plus, RefreshCw, RotateCcw, Trash2 } from 'lucide-react';
import { api } from '../../api/client';
import type { SnapshotMeta } from '../../api/types';
import { usePolledData } from '../../hooks/usePolled';
import { useAuth } from '../../state/auth';
import { useToast } from '../../state/toast';
import { ConfirmModal } from '../../components/SlideOver';
import { Btn, Card, EmptyState, ErrorBanner, Input } from '../../components/ui';
import { formatBytes, formatRelativeTime, formatTimestamp } from '../../utils/format';

export function SnapshotsTab({ sandboxId, onMutated }: { sandboxId: string; onMutated: () => Promise<void> }) {
  const { isAdmin } = useAuth();
  const { pushError, pushSuccess } = useToast();
  const { data: snapshots, loading, error: loadError, reload } = usePolledData(
    async (sig) => (await api.listSnapshots(sandboxId, isAdmin, sig)).snapshots ?? [],
    { initial: [] as SnapshotMeta[], deps: [sandboxId, isAdmin], poll: false, trackUpdated: false, reportReachability: false, errorTitle: 'Failed to load snapshots' },
  );

  const [newName, setNewName] = useState('');
  const [creating, setCreating] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<SnapshotMeta | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SnapshotMeta | null>(null);
  const [busy, setBusy] = useState(false);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newName.trim();
    if (!trimmed) return;
    setCreating(true);
    try {
      const meta = await api.createSnapshot(sandboxId, trimmed);
      pushSuccess('Snapshot created', `${meta.name} (${meta.file_count} files, ${formatBytes(meta.total_bytes)})`);
      setNewName(''); reload(); await onMutated();
    } catch (err) { pushError('Create snapshot failed', err); }
    finally { setCreating(false); }
  };

  const runSnapOp = async (snap: SnapshotMeta, kind: 'restore' | 'delete') => {
    setBusy(true);
    try {
      if (kind === 'restore') {
        await api.restoreSnapshot(sandboxId, snap.name);
        pushSuccess('Snapshot restored', `Workspace rolled back to '${snap.name}'.`);
        setRestoreTarget(null);
      } else {
        await api.deleteSnapshot(sandboxId, snap.name);
        pushSuccess('Snapshot deleted', `Snapshot '${snap.name}' removed.`);
        setDeleteTarget(null);
      }
      reload(); await onMutated();
    } catch (err) { pushError(`${kind === 'restore' ? 'Restore' : 'Delete'} snapshot failed`, err); }
    finally { setBusy(false); }
  };

  return (
    <div className="space-y-4 text-xs">
      {isAdmin ? (
        <form onSubmit={(e) => void handleCreate(e)} className="surface-card rounded-xl p-4 flex flex-wrap items-end justify-between gap-3">
          <div className="flex-1 min-w-[220px] space-y-1">
            <label htmlFor="new-snap-name" className="block font-semibold text-slate-700 dark:text-slate-200">Create Point-in-Time Snapshot</label>
            <p className="text-[11px] text-slate-500">Captures the sandbox&apos;s current <code>/workspace</code> state (encrypted at rest for encrypted sandboxes) so you can roll back cleanly at any time.</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Input id="new-snap-name" mono value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="e.g. before-migration" className="!w-52" />
            <Btn type="submit" variant="primary" size="md" disabled={creating || !newName.trim()}><Plus className="h-3.5 w-3.5" /> {creating ? 'Creating…' : 'Create Snapshot'}</Btn>
            <Btn onClick={reload} title="Refresh snapshots"><RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /></Btn>
          </div>
        </form>
      ) : (
        <div className="flex justify-end">
          <Btn onClick={reload} title="Refresh snapshots"><RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh</Btn>
        </div>
      )}

      {loadError && <ErrorBanner message={loadError} onRetry={reload} />}

      <Card className="overflow-hidden">
        {loading && snapshots.length === 0 ? (
          <EmptyState description="Loading snapshots…" />
        ) : snapshots.length === 0 ? (
          <EmptyState className="p-10" icon={<Camera className="h-7 w-7" />} title="No snapshots created yet" description={<>Enter a snapshot name above (alphanumeric, <code>-</code>, <code>_</code>) to save a checkpoint of <code>/workspace</code>.</>} />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-500">
                  <th className="py-2.5 pl-4 pr-3 font-medium">Snapshot Name</th><th className="py-2.5 pr-3 font-medium">Files</th>
                  <th className="py-2.5 pr-3 font-medium">Total Size</th><th className="py-2.5 pr-3 font-medium">Created</th>
                  <th className="py-2.5 pr-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                {snapshots.map((snap) => (
                  <tr key={snap.name} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                    <td className="py-2.5 pl-4 pr-3 font-mono font-semibold flex items-center gap-1.5"><History className="h-3.5 w-3.5 text-emerald-500 shrink-0" /> {snap.name}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-slate-300">{snap.file_count}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-slate-300">{formatBytes(snap.total_bytes)}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-500 whitespace-nowrap" title={formatTimestamp(snap.created_at)}>{formatRelativeTime(snap.created_at)}</td>
                    <td className="py-2.5 pr-4 text-right">
                      {isAdmin ? (
                        <div className="inline-flex items-center gap-1.5">
                          <Btn size="xs" variant="sky" onClick={() => setRestoreTarget(snap)}><RotateCcw className="h-3 w-3" /> Restore</Btn>
                          <button type="button" onClick={() => setDeleteTarget(snap)} className="rounded-md p-1.5 text-slate-400 hover:bg-rose-500/10 hover:text-rose-500 cursor-pointer" title={`Delete snapshot ${snap.name}`}><Trash2 className="h-3.5 w-3.5" /></button>
                        </div>
                      ) : <span className="text-slate-400">—</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <ConfirmModal open={!!restoreTarget} onClose={() => setRestoreTarget(null)} onConfirm={() => restoreTarget && void runSnapOp(restoreTarget, 'restore')} title={`Restore snapshot "${restoreTarget?.name ?? ''}"?`} description="Replaces the sandbox's current /workspace files with the contents saved in this snapshot. Unsaved workspace changes since the snapshot will be overwritten." confirmLabel="Restore Snapshot" danger busy={busy} />
      <ConfirmModal open={!!deleteTarget} onClose={() => setDeleteTarget(null)} onConfirm={() => deleteTarget && void runSnapOp(deleteTarget, 'delete')} title={`Delete snapshot "${deleteTarget?.name ?? ''}"?`} description="Permanently removes this snapshot from local and object-store storage." confirmLabel="Delete Snapshot" danger busy={busy} />
    </div>
  );
}
