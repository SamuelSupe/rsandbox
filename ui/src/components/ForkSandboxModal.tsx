import { useEffect, useState } from 'react';
import { GitFork, ShieldAlert } from 'lucide-react';
import { api } from '../api/client';
import type { SandboxInstance, SnapshotMeta } from '../api/types';
import { useI18n } from '../state/i18n';
import { useToast } from '../state/toast';
import { ConfirmModal } from './SlideOver';
import { CheckBox, Field, Input, Select } from './ui';

interface ForkSandboxModalProps {
  sandbox: SandboxInstance | null; onClose: () => void; onForked: (child: SandboxInstance) => void;
}

export function ForkSandboxModal({ sandbox, onClose, onForked }: ForkSandboxModalProps) {
  const { t } = useI18n();
  const { pushError, pushSuccess } = useToast();
  const [form, setForm] = useState({ name: '', fromSnapshot: '', copyKeychain: false, startAfter: true });
  const [snapshots, setSnapshots] = useState<SnapshotMeta[]>([]);
  const [busy, setBusy] = useState(false);
  const sandboxId = sandbox?.id ?? null;
  const initialName = sandbox?.name ?? '';

  useEffect(() => {
    if (!sandboxId) return;
    setForm({ name: initialName ? `${initialName}-fork` : '', fromSnapshot: '', copyKeychain: false, startAfter: true });
    setSnapshots([]);
    const ac = new AbortController();
    void api.listSnapshots(sandboxId, false, ac.signal)
      .then((res) => { if (!ac.signal.aborted) setSnapshots(res.snapshots ?? []); })
      .catch(() => {});
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sandboxId]);

  const handleConfirm = async () => {
    if (!sandbox) return;
    setBusy(true);
    try {
      const child = await api.forkSandbox(sandbox.id, {
        ...(form.name.trim() ? { name: form.name.trim() } : {}),
        ...(form.fromSnapshot ? { from_snapshot: form.fromSnapshot } : {}),
        copy_keychain: form.copyKeychain,
        start: form.startAfter,
      });
      pushSuccess('Sandbox forked', `${child.name ?? child.id} cloned from ${sandbox.name ?? sandbox.id}`);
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
      open={!!sandbox} onClose={onClose} onConfirm={() => void handleConfirm()}
      title={t('sandbox.forkTitle')} description={t('sandbox.forkDesc')} confirmLabel={t('sandbox.fork')} busy={busy}
      extra={sandbox ? (
        <div className="space-y-3 text-xs">
          <div className="flex items-center gap-1.5 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-2.5 py-1.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
            <GitFork className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
            <span className="truncate">source: {sandbox.name ?? sandbox.id} ({sandbox.encrypted ? 'encrypted → fresh DEK' : 'plaintext → CoW'})</span>
          </div>
          <Field label="Child Sandbox Name (optional)" htmlFor="fork-sbx-name">
            <Input id="fork-sbx-name" mono value={form.name} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} placeholder="e.g. experiment-branch-1" />
          </Field>
          <Field label="Base State / Snapshot" htmlFor="fork-from-snap">
            <Select id="fork-from-snap" mono value={form.fromSnapshot} onChange={(e) => setForm((f) => ({ ...f, fromSnapshot: e.target.value }))}>
              <option value="">Live current workspace state</option>
              {snapshots.map((snap) => <option key={snap.name} value={snap.name}>snapshot: {snap.name} ({snap.file_count} files)</option>)}
            </Select>
          </Field>
          <div className="space-y-2 pt-1">
            <CheckBox checked={form.startAfter} onChange={(v) => setForm((f) => ({ ...f, startAfter: v }))} label="Start child sandbox immediately after fork" />
            <CheckBox checked={form.copyKeychain} onChange={(v) => setForm((f) => ({ ...f, copyKeychain: v }))} label="Copy Keychain secrets to child (re-encrypted under child identity)" />
            {form.copyKeychain && (
              <div className="flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-300">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                <span>Child sandbox will receive copies of all parent Keychain credentials.</span>
              </div>
            )}
          </div>
        </div>
      ) : undefined}
    />
  );
}
