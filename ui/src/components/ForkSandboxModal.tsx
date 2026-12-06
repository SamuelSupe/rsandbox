import { useEffect, useState } from 'react';
import { GitFork, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';
import type { SandboxInstance, SnapshotMeta } from '../api/types';
import { useI18n } from '../state/i18n';
import { useToast } from '../state/toast';
import { ConfirmModal } from './SlideOver';

interface ForkSandboxModalProps {
  sandbox: SandboxInstance | null;
  onClose: () => void;
  onForked: (child: SandboxInstance) => void;
}

export function ForkSandboxModal({ sandbox, onClose, onForked }: ForkSandboxModalProps) {
  const { t } = useI18n();
  const { pushError, pushSuccess } = useToast();

  const [name, setName] = useState('');
  const [fromSnapshot, setFromSnapshot] = useState('');
  const [copyKeychain, setCopyKeychain] = useState(false);
  const [startAfter, setStartAfter] = useState(true);
  const [snapshots, setSnapshots] = useState<SnapshotMeta[]>([]);
  const [busy, setBusy] = useState(false);

  const sandboxId = sandbox?.id ?? null;
  const sandboxInitialName = sandbox?.name ?? '';

  useEffect(() => {
    if (!sandboxId) return;
    setName(sandboxInitialName ? `${sandboxInitialName}-fork` : '');
    setFromSnapshot('');
    setCopyKeychain(false);
    setStartAfter(true);
    setSnapshots([]);

    const ac = new AbortController();
    void api
      .listSnapshots(sandboxId, false, ac.signal)
      .then((res) => {
        if (!ac.signal.aborted) setSnapshots(res.snapshots ?? []);
      })
      .catch(() => {
        // snapshots optional when sandbox is stopped/hibernated
      });
    return () => ac.abort();
    // Keyed strictly on sandboxId so periodic 10s sandbox polling never wipes user edits!
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sandboxId]);

  const handleConfirm = async () => {
    if (!sandbox) return;
    setBusy(true);
    try {
      const child = await api.forkSandbox(sandbox.id, {
        ...(name.trim() ? { name: name.trim() } : {}),
        ...(fromSnapshot ? { from_snapshot: fromSnapshot } : {}),
        copy_keychain: copyKeychain,
        start: startAfter,
      });
      pushSuccess(
        'Sandbox forked',
        `${child.name ?? child.id} cloned from ${sandbox.name ?? sandbox.id}`,
      );
      onClose();
      onForked(child);
    } catch (err) {
      pushError('Fork sandbox failed', err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <ConfirmModal
      open={!!sandbox}
      onClose={onClose}
      onConfirm={() => void handleConfirm()}
      title={t('sandbox.forkTitle')}
      description={t('sandbox.forkDesc')}
      confirmLabel={t('sandbox.fork')}
      busy={busy}
      extra={
        sandbox ? (
          <div className="space-y-3 text-xs">
            <div className="flex items-center gap-1.5 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2.5 py-1.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
              <GitFork className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
              <span className="truncate">
                source: {sandbox.name ?? sandbox.id} ({sandbox.encrypted ? 'encrypted → fresh DEK' : 'plaintext → CoW'})
              </span>
            </div>

            <div>
              <label htmlFor="fork-sbx-name" className="block font-medium mb-1">
                Child Sandbox Name (optional)
              </label>
              <input
                id="fork-sbx-name"
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="e.g. experiment-branch-1"
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
              />
            </div>

            <div>
              <label htmlFor="fork-from-snap" className="block font-medium mb-1">
                Base State / Snapshot
              </label>
              <select
                id="fork-from-snap"
                value={fromSnapshot}
                onChange={(e) => setFromSnapshot(e.target.value)}
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
              >
                <option value="">Live current workspace state</option>
                {snapshots.map((snap) => (
                  <option key={snap.name} value={snap.name}>
                    snapshot: {snap.name} ({snap.file_count} files)
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-2 pt-1">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={startAfter}
                  onChange={(e) => setStartAfter(e.target.checked)}
                />
                <span>Start child sandbox immediately after fork</span>
              </label>

              <label className="flex items-start gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={copyKeychain}
                  onChange={(e) => setCopyKeychain(e.target.checked)}
                  className="mt-0.5"
                />
                <span className="text-slate-600 dark:text-slate-300">
                  Copy Keychain secrets to child (re-encrypted under child identity)
                </span>
              </label>
              {copyKeychain && (
                <div className="flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-300">
                  <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                  <span>Child sandbox will receive copies of all parent Keychain credentials.</span>
                </div>
              )}
            </div>
          </div>
        ) : undefined
      }
    />
  );
}
