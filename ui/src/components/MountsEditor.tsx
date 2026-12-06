import { HardDrive, Plus, Trash2 } from 'lucide-react';
import type { MountAccessMode, VolumeKind, VolumeMountRequest } from '../api/types';
import { useI18n } from '../state/i18n';

interface MountsEditorProps {
  value: VolumeMountRequest[];
  onChange: (next: VolumeMountRequest[]) => void;
  showPlaintextOption?: boolean;
  compact?: boolean;
}

const DEFAULT_MOUNT: VolumeMountRequest = {
  name: '',
  kind: 'object_store_ro',
  source: '',
  target: '',
  mode: 'ro',
  allow_exec: false,
  plaintext: false,
};

export function MountsEditor({
  value,
  onChange,
  showPlaintextOption = true,
  compact = false,
}: MountsEditorProps) {
  const { t } = useI18n();

  const addMount = () => {
    const idx = value.length + 1;
    onChange([
      ...value,
      {
        ...DEFAULT_MOUNT,
        name: `data-${idx}`,
        target: `/data/data-${idx}`,
      },
    ]);
  };

  const updateRow = (idx: number, patch: Partial<VolumeMountRequest>) => {
    const next = value.map((item, i) => {
      if (i !== idx) return item;
      const merged = { ...item, ...patch };
      if (patch.kind === 'object_store_ro') {
        merged.mode = 'ro';
      } else if (patch.kind === 'object_store_rw') {
        merged.mode = 'rw';
      }
      return merged;
    });
    onChange(next);
  };

  const removeRow = (idx: number) => {
    onChange(value.filter((_, i) => i !== idx));
  };

  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
          <HardDrive className="h-3.5 w-3.5 text-emerald-500" />
          <span>{t('mounts.title')}</span>
          <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono text-slate-500">
            {value.length}
          </span>
        </div>
        <button
          type="button"
          onClick={addMount}
          className="inline-flex items-center gap-1 rounded-md border border-hairline px-2 py-1 text-[11px] font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
        >
          <Plus className="h-3 w-3" /> {t('mounts.add')}
        </button>
      </div>

      {value.length === 0 ? (
        <div className="rounded-lg border border-dashed border-hairline px-3 py-3 text-[11px] text-slate-500 dark:text-slate-400">
          {t('mounts.empty')}
        </div>
      ) : (
        <div className="space-y-2">
          {value.map((m, idx) => (
            <div
              key={idx}
              className="rounded-lg border border-hairline bg-slate-50/70 dark:bg-slate-900/50 p-2.5 space-y-2"
            >
              <div
                className={`grid gap-2 ${
                  compact ? 'grid-cols-1 sm:grid-cols-2' : 'grid-cols-1 sm:grid-cols-4'
                }`}
              >
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-0.5">
                    {t('mounts.name')}
                  </label>
                  <input
                    value={m.name}
                    onChange={(e) => updateRow(idx, { name: e.target.value })}
                    placeholder="dataset"
                    className="w-full rounded border border-hairline bg-white dark:bg-[#0d1118] px-2 py-1 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-0.5">
                    {t('mounts.kind')}
                  </label>
                  <select
                    value={m.kind}
                    onChange={(e) => updateRow(idx, { kind: e.target.value as VolumeKind })}
                    className="w-full rounded border border-hairline bg-white dark:bg-[#0d1118] px-2 py-1 text-xs"
                  >
                    <option value="object_store_ro">object_store_ro</option>
                    <option value="object_store_rw">object_store_rw</option>
                    <option value="host_path">host_path</option>
                  </select>
                </div>
                <div className={compact ? '' : 'sm:col-span-2'}>
                  <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-0.5">
                    {t('mounts.source')}
                  </label>
                  <input
                    value={m.source}
                    onChange={(e) => updateRow(idx, { source: e.target.value })}
                    placeholder={
                      m.kind === 'host_path'
                        ? '/srv/shared/models'
                        : 'datasets/corpus-v1'
                    }
                    className="w-full rounded border border-hairline bg-white dark:bg-[#0d1118] px-2 py-1 text-xs font-mono"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-end justify-between gap-2">
                <div className="flex flex-wrap items-end gap-2 flex-1 min-w-0">
                  <div className="min-w-[140px] flex-1">
                    <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-0.5">
                      {t('mounts.target')}
                    </label>
                    <input
                      value={m.target ?? ''}
                      onChange={(e) => updateRow(idx, { target: e.target.value })}
                      placeholder={m.name ? `/data/${m.name}` : '/data/vol'}
                      className="w-full rounded border border-hairline bg-white dark:bg-[#0d1118] px-2 py-1 text-xs font-mono"
                    />
                  </div>
                  <div className="w-24">
                    <label className="block text-[10px] uppercase tracking-wider text-slate-500 mb-0.5">
                      {t('mounts.mode')}
                    </label>
                    <select
                      value={m.mode ?? (m.kind === 'object_store_rw' ? 'rw' : 'ro')}
                      disabled={m.kind !== 'host_path'}
                      onChange={(e) => updateRow(idx, { mode: e.target.value as MountAccessMode })}
                      className="w-full rounded border border-hairline bg-white dark:bg-[#0d1118] px-2 py-1 text-xs font-mono disabled:opacity-60"
                    >
                      <option value="ro">ro</option>
                      <option value="rw">rw</option>
                    </select>
                  </div>
                  <label className="inline-flex items-center gap-1.5 text-[11px] pb-1 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={Boolean(m.allow_exec)}
                      onChange={(e) => updateRow(idx, { allow_exec: e.target.checked })}
                    />
                    {t('mounts.exec')}
                  </label>
                  {showPlaintextOption && (
                    <label
                      className="inline-flex items-center gap-1.5 text-[11px] pb-1 cursor-pointer"
                      title="Explicitly allow unencrypted mount inside an encrypted sandbox"
                    >
                      <input
                        type="checkbox"
                        checked={Boolean(m.plaintext)}
                        onChange={(e) => updateRow(idx, { plaintext: e.target.checked })}
                      />
                      {t('mounts.plaintext')}
                    </label>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => removeRow(idx)}
                  aria-label="Remove mount"
                  className="rounded p-1.5 text-rose-500 hover:bg-rose-500/10 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** Normalizes MountsEditor rows before sending to the API (omits blank optional target). */
export function cleanVolumeMounts(mounts: VolumeMountRequest[]): VolumeMountRequest[] {
  return mounts
    .filter((m) => m.name.trim() && m.source.trim())
    .map((m) => ({
      name: m.name.trim(),
      kind: m.kind,
      source: m.source.trim(),
      ...(m.target?.trim() ? { target: m.target.trim() } : {}),
      ...(m.mode ? { mode: m.mode } : {}),
      ...(m.allow_exec ? { allow_exec: true } : {}),
      ...(m.plaintext ? { plaintext: true } : {}),
    }));
}
