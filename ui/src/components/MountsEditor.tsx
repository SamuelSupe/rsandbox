import { HardDrive, Plus, Trash2 } from 'lucide-react';
import type { MountAccessMode, VolumeKind, VolumeMountRequest } from '../api/types';
import { useI18n } from '../state/i18n';
import { Btn, CheckBox, Input, Select } from './ui';

interface MountsEditorProps {
  value: VolumeMountRequest[]; onChange: (next: VolumeMountRequest[]) => void;
  showPlaintextOption?: boolean; compact?: boolean;
}

const DEFAULT_MOUNT: VolumeMountRequest = {
  name: '', kind: 'object_store_ro', source: '', target: '', mode: 'ro', allow_exec: false, plaintext: false,
};

export function MountsEditor({ value, onChange, showPlaintextOption = true, compact = false }: MountsEditorProps) {
  const { t } = useI18n();
  const addMount = () => {
    const idx = value.length + 1;
    onChange([...value, { ...DEFAULT_MOUNT, name: `data-${idx}`, target: `/data/data-${idx}` }]);
  };
  const updateRow = (idx: number, patch: Partial<VolumeMountRequest>) =>
    onChange(value.map((item, i) => {
      if (i !== idx) return item;
      const m = { ...item, ...patch };
      if (patch.kind === 'object_store_ro') m.mode = 'ro';
      else if (patch.kind === 'object_store_rw') m.mode = 'rw';
      return m;
    }));

  const lbl = 'block text-[10px] uppercase tracking-wider text-slate-500 mb-0.5';
  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
          <HardDrive className="h-3.5 w-3.5 text-emerald-500" />
          <span>{t('mounts.title')}</span>
          <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 text-[10px] font-mono text-slate-500">{value.length}</span>
        </div>
        <Btn size="xs" onClick={addMount}><Plus className="h-3 w-3" /> {t('mounts.add')}</Btn>
      </div>

      {value.length === 0 ? (
        <div className="rounded-lg border border-dashed border-hairline px-3 py-3 text-[11px] text-slate-500 dark:text-slate-400">{t('mounts.empty')}</div>
      ) : (
        <div className="space-y-2">
          {value.map((m, idx) => (
            <div key={idx} className="rounded-lg border border-hairline bg-slate-50/70 dark:bg-slate-900/50 p-2.5 space-y-2">
              <div className={`grid gap-2 ${compact ? 'grid-cols-1 sm:grid-cols-2' : 'grid-cols-1 sm:grid-cols-4'}`}>
                <div>
                  <label className={lbl}>{t('mounts.name')}</label>
                  <Input mono value={m.name} onChange={(e) => updateRow(idx, { name: e.target.value })} placeholder="dataset" className="!py-1 !px-2 bg-white dark:bg-[#0d1118]" />
                </div>
                <div>
                  <label className={lbl}>{t('mounts.kind')}</label>
                  <Select value={m.kind} onChange={(e) => updateRow(idx, { kind: e.target.value as VolumeKind })} className="!py-1 !px-2 bg-white dark:bg-[#0d1118]">
                    <option value="object_store_ro">object_store_ro</option>
                    <option value="object_store_rw">object_store_rw</option>
                    <option value="host_path">host_path</option>
                  </Select>
                </div>
                <div className={compact ? '' : 'sm:col-span-2'}>
                  <label className={lbl}>{t('mounts.source')}</label>
                  <Input mono value={m.source} onChange={(e) => updateRow(idx, { source: e.target.value })} placeholder={m.kind === 'host_path' ? '/srv/shared/models' : 'datasets/corpus-v1'} className="!py-1 !px-2 bg-white dark:bg-[#0d1118]" />
                </div>
              </div>

              <div className="flex flex-wrap items-end justify-between gap-2">
                <div className="flex flex-wrap items-end gap-2 flex-1 min-w-0">
                  <div className="min-w-[140px] flex-1">
                    <label className={lbl}>{t('mounts.target')}</label>
                    <Input mono value={m.target ?? ''} onChange={(e) => updateRow(idx, { target: e.target.value })} placeholder={m.name ? `/data/${m.name}` : '/data/vol'} className="!py-1 !px-2 bg-white dark:bg-[#0d1118]" />
                  </div>
                  <div className="w-24">
                    <label className={lbl}>{t('mounts.mode')}</label>
                    <Select mono value={m.mode ?? (m.kind === 'object_store_rw' ? 'rw' : 'ro')} disabled={m.kind !== 'host_path'} onChange={(e) => updateRow(idx, { mode: e.target.value as MountAccessMode })} className="!py-1 !px-2 bg-white dark:bg-[#0d1118]">
                      <option value="ro">ro</option>
                      <option value="rw">rw</option>
                    </Select>
                  </div>
                  <CheckBox checked={Boolean(m.allow_exec)} onChange={(v) => updateRow(idx, { allow_exec: v })} label={t('mounts.exec')} className="!text-[11px] pb-1" />
                  {showPlaintextOption && (
                    <CheckBox checked={Boolean(m.plaintext)} onChange={(v) => updateRow(idx, { plaintext: v })} label={t('mounts.plaintext')} title="Explicitly allow unencrypted mount inside an encrypted sandbox" className="!text-[11px] pb-1" />
                  )}
                </div>
                <button type="button" onClick={() => onChange(value.filter((_, i) => i !== idx))} aria-label="Remove mount" className="rounded p-1.5 text-rose-500 hover:bg-rose-500/10 cursor-pointer">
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

export function cleanVolumeMounts(mounts: VolumeMountRequest[]): VolumeMountRequest[] {
  return mounts
    .filter((m) => m.name.trim() && m.source.trim())
    .map((m) => ({
      name: m.name.trim(), kind: m.kind, source: m.source.trim(),
      ...(m.target?.trim() ? { target: m.target.trim() } : {}),
      ...(m.mode ? { mode: m.mode } : {}),
      ...(m.allow_exec ? { allow_exec: true } : {}),
      ...(m.plaintext ? { plaintext: true } : {}),
    }));
}
