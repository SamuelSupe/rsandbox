import React, { useState } from 'react';
import { Sliders, Plus, Edit3, Trash2, Shield, Cpu, Lock, Code2, ListChecks, AlertTriangle } from 'lucide-react';
import { api } from '../api/client';
import type { CgroupMode, ImageManifest, NetworkPolicy, SandboxProfile, StorageDriverKind, SyncStrategy } from '../api/types';
import { usePolledData } from '../hooks/usePolled';
import { useAuth } from '../state/auth';
import { useToast } from '../state/toast';
import { SlideOver, ConfirmModal } from '../components/SlideOver';
import { MountsEditor, cleanVolumeMounts } from '../components/MountsEditor';
import { Badge, Btn, Card, CheckBox, EmptyState, ErrorBanner, Field, Input, ModeToggle, PageHeader, Select, Textarea } from '../components/ui';
import { formatBytes, formatCpuCores, formatRelativeTime } from '../utils/format';
import { formatKvLines, parseKvLines } from '../utils/kv';
import { parseProfileJson } from '../utils/uiHelpers';

const defaultProfile = (image = 'default'): SandboxProfile => ({
  name: '', image, writable_rootfs: false, storage_driver: 'auto', allow_cmds: null,
  network_policy: 'isolated', bind_cli_net: [], max_net_mb: 64, allow_private_net: false,
  limits: {
    timeout_ms: 30_000, max_output_bytes: 1024 * 1024, max_file_size_bytes: 128 * 1024 * 1024,
    max_open_files: 512, memory_limit_bytes: 512 * 1024 * 1024, storage_quota_bytes: 512 * 1024 * 1024,
    memory_high_bytes: null, memory_swap_max_bytes: null, address_space_limit_bytes: null,
    cpu_quota_us: 100_000, cpu_period_us: 100_000, cpu_weight: null, pids_max: 256, cgroup_mode: 'auto',
  },
  encrypted: false, key_ref: null, sync_strategy: 'write_back', checkpoint_interval_secs: 30,
  idle_ttl_secs: 300, min_warm_pool: 0, env: {}, default_mounts: [], node_selector: {},
});

const toMb = (b?: number | null) => (b ? String(Math.round(b / 1048576)) : '');
const fromMb = (s: string) => { const n = Number(s.trim()); return s.trim() && Number.isFinite(n) && n > 0 ? Math.round(n * 1048576) : null; };
const profileToTexts = (p: SandboxProfile) => ({
  allowCmds: p.allow_cmds ? p.allow_cmds.join(', ') : '',
  bindRules: (p.bind_cli_net ?? []).join('\n'),
  env: formatKvLines(p.env),
  selector: formatKvLines(p.node_selector),
  cpuCores: p.limits?.cpu_quota_us && p.limits?.cpu_period_us ? String(Number((p.limits.cpu_quota_us / p.limits.cpu_period_us).toFixed(2))) : '',
});

export function ProfilesPage() {
  const { isAdmin } = useAuth();
  const { pushError, pushSuccess } = useToast();
  const { data, loading, error: loadError, reload } = usePolledData(
    async (sig) => {
      const [profiles, images] = await Promise.all([api.listProfiles(sig), api.listImages(sig).catch(() => [] as ImageManifest[])]);
      return { profiles, images };
    },
    { initial: { profiles: [] as SandboxProfile[], images: [] as ImageManifest[] }, errorTitle: 'Failed to load profiles', dedupeKey: 'profiles-load-error' },
  );
  const { profiles, images } = data;

  const [editorOpen, setEditorOpen] = useState(false);
  const [editorMode, setEditorMode] = useState<'form' | 'json'>('form');
  const [formTab, setFormTab] = useState<'general' | 'resources' | 'security' | 'lifecycle'>('general');
  const [draft, setDraft] = useState<SandboxProfile>(defaultProfile());
  const [texts, setTexts] = useState(() => profileToTexts(defaultProfile()));
  const [rawJson, setRawJson] = useState('');
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<SandboxProfile | null>(null);
  const [deleting, setDeleting] = useState(false);

  const setLim = (patch: Partial<SandboxProfile['limits']>) => setDraft((d) => ({ ...d, limits: { ...d.limits, ...patch } }));
  const setTxt = (patch: Partial<typeof texts>) => setTexts((t) => ({ ...t, ...patch }));

  const openEditor = (existing?: SandboxProfile) => {
    const p = existing ? structuredClone(existing) : defaultProfile(images[0]?.name ?? 'default');
    setDraft(p); setTexts(profileToTexts(p)); setRawJson(JSON.stringify(p, null, 2));
    setJsonError(null); setEditorMode('form'); setFormTab('general'); setEditorOpen(true);
  };

  const buildPayload = (): SandboxProfile => {
    const allow = texts.allowCmds.split(',').map((s) => s.trim()).filter(Boolean);
    const period = draft.limits.cpu_period_us || 100_000;
    const cores = texts.cpuCores.trim() ? Number(texts.cpuCores.trim()) : null;
    const cpu_quota_us = cores !== null && Number.isFinite(cores) && cores > 0 ? Math.max(1000, Math.round(cores * period)) : null;
    return {
      ...draft, name: draft.name.trim(), image: draft.image.trim() || 'default',
      allow_cmds: allow.length > 0 ? allow : null,
      bind_cli_net: texts.bindRules.split('\n').map((s) => s.trim()).filter(Boolean),
      env: parseKvLines(texts.env), node_selector: parseKvLines(texts.selector),
      default_mounts: cleanVolumeMounts(draft.default_mounts ?? []),
      limits: { ...draft.limits, cpu_period_us: period, cpu_quota_us },
    };
  };

  const switchMode = (next: 'form' | 'json') => {
    if (next === editorMode) return;
    if (next === 'json') {
      const built = buildPayload();
      setDraft(built); setRawJson(JSON.stringify(built, null, 2)); setJsonError(null); setEditorMode('json');
    } else {
      try {
        const parsed = parseProfileJson(rawJson, defaultProfile(images[0]?.name ?? 'default'));
        setDraft(parsed); setTexts(profileToTexts(parsed)); setJsonError(null); setEditorMode('form');
      } catch (e) { setJsonError(e instanceof Error ? e.message : 'Invalid JSON'); }
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    let payload: SandboxProfile;
    if (editorMode === 'json') {
      try { payload = parseProfileJson(rawJson, defaultProfile(images[0]?.name ?? 'default')); }
      catch (err) { setJsonError(err instanceof Error ? err.message : 'Invalid JSON'); return; }
    } else payload = buildPayload();

    if (!payload.name?.trim()) { pushError('Validation failed', 'Profile name is required'); return; }
    if (payload.limits?.memory_high_bytes && payload.limits?.memory_limit_bytes && payload.limits.memory_high_bytes > payload.limits.memory_limit_bytes) {
      pushError('Validation failed', 'memory_high_bytes cannot exceed memory_limit_bytes');
      return;
    }
    setSaving(true);
    try {
      await api.upsertProfile(payload);
      pushSuccess('Profile saved', `Profile '${payload.name}' upserted.`);
      setEditorOpen(false); reload();
    } catch (err) { pushError('Failed to save profile', err); }
    finally { setSaving(false); }
  };

  const handleDelete = async (prof: SandboxProfile) => {
    setDeleting(true);
    try {
      await api.deleteProfile(prof.name);
      pushSuccess('Profile deleted', `Profile '${prof.name}' removed.`);
      setDeleteTarget(null); reload();
    } catch (err) { pushError('Delete profile failed', err); }
    finally { setDeleting(false); }
  };

  const numField = (label: string, val: string | number, onChange: (v: string) => void, extra?: { min?: number; max?: number; step?: string; placeholder?: string }) => (
    <Field key={label} label={label}>
      <Input mono type="number" value={val} onChange={(e) => onChange(e.target.value)} {...extra} />
    </Field>
  );

  return (
    <div className="space-y-4">
      <PageHeader
        left={<p className="text-xs text-slate-500 dark:text-slate-400">Reusable sandbox security, cgroups v2 resource limits, Per-CLI NetGateway rules, and warm-pool policy templates.</p>}
        right={isAdmin ? <Btn variant="primary" size="md" onClick={() => openEditor()}><Plus className="h-3.5 w-3.5" /> New Profile</Btn> : undefined}
      />

      {loadError && <ErrorBanner message={loadError} onRetry={reload} />}

      {loading && profiles.length === 0 ? (
        <Card><EmptyState description="Loading profiles…" /></Card>
      ) : profiles.length === 0 ? (
        <Card><EmptyState className="p-10" icon={<Sliders className="h-7 w-7" />} description="No profiles defined yet. Create a profile to launch sandboxes." /></Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {profiles.map((p) => (
            <Card key={p.name} className="p-4 flex flex-col justify-between gap-3">
              <div>
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-semibold">{p.name}</span>
                      {p.encrypted && <Badge pill tone="indigo" className="!text-[10px]"><Lock className="h-2.5 w-2.5" /> Encrypted</Badge>}
                      <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-300">img:{p.image}</span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500 font-mono">
                      sync={p.sync_strategy} · idle_ttl={p.idle_ttl_secs}s · warm_pool={p.min_warm_pool}
                      {p.updated_at ? ` · updated ${formatRelativeTime(p.updated_at)}` : ''}
                    </div>
                  </div>
                  {isAdmin && (
                    <div className="flex items-center gap-1">
                      <Btn size="xs" onClick={() => openEditor(p)} title="Edit profile"><Edit3 className="h-3.5 w-3.5" /></Btn>
                      <Btn size="xs" variant="ghost" onClick={() => setDeleteTarget(p)} title="Delete profile" className="border border-hairline hover:!bg-rose-500/10 hover:!text-rose-500"><Trash2 className="h-3.5 w-3.5" /></Btn>
                    </div>
                  )}
                </div>

                <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] font-mono">
                  <div className="surface-subtle rounded-lg px-2.5 py-1.5 flex items-center justify-between">
                    <span className="text-slate-500 inline-flex items-center gap-1"><Cpu className="h-3 w-3 text-cyan-500" /> cgroup ({p.limits.cgroup_mode})</span>
                    <span>{p.limits.memory_limit_bytes ? formatBytes(p.limits.memory_limit_bytes) : 'RAM ∞'} / {formatCpuCores(p.limits.cpu_quota_us, p.limits.cpu_period_us)}</span>
                  </div>
                  <div className="surface-subtle rounded-lg px-2.5 py-1.5 flex items-center justify-between">
                    <span className="text-slate-500 inline-flex items-center gap-1"><Shield className="h-3 w-3 text-emerald-500" /> Network</span>
                    <span>{p.network_policy}{p.bind_cli_net.length > 0 ? ` (${p.bind_cli_net.length} rules)` : ''}</span>
                  </div>
                </div>

                <div className="mt-2 flex flex-wrap gap-1.5 text-[10px] font-mono text-slate-500 dark:text-slate-400">
                  <span className="rounded border border-hairline px-1.5 py-0.5">pids_max={p.limits.pids_max ?? '∞'}</span>
                  <span className="rounded border border-hairline px-1.5 py-0.5">timeout={p.limits.timeout_ms}ms</span>
                  <span className="rounded border border-hairline px-1.5 py-0.5">rootfs={p.writable_rootfs ? `rw(${p.storage_driver})` : 'ro'}</span>
                  {p.allow_cmds && p.allow_cmds.length > 0 && <span className="rounded border border-hairline px-1.5 py-0.5">allow_cmds={p.allow_cmds.join(',')}</span>}
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      <SlideOver open={editorOpen} onClose={() => setEditorOpen(false)} title={draft.name ? `Edit Profile: ${draft.name}` : 'Create Sandbox Profile'} subtitle="Configure isolation, cgroups v2 hard resource limits, Per-CLI NetGateway rules, and sync strategy" widthClass="max-w-2xl">
        <form onSubmit={(e) => void handleSave(e)} className="space-y-4 text-xs">
          <div className="flex items-center justify-between border-b border-hairline pb-3">
            <ModeToggle value={editorMode} onChange={switchMode} options={[
              { value: 'form', label: 'Guided Form', icon: <ListChecks className="h-3.5 w-3.5" /> },
              { value: 'json', label: 'Raw JSON', icon: <Code2 className="h-3.5 w-3.5" /> },
            ]} />
          </div>

          {editorMode === 'json' ? (
            <div className="space-y-2">
              <Textarea mono rows={24} value={rawJson} onChange={(e) => setRawJson(e.target.value)} spellCheck={false} className="p-3 leading-relaxed" />
              {jsonError && <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-rose-500">JSON Error: {jsonError}</div>}
            </div>
          ) : (
            <>
              <div className="flex flex-wrap gap-1 border-b border-hairline pb-2">
                {([['general', 'General & Storage'], ['resources', 'Resources (cgroups v2)'], ['security', 'Security & Network'], ['lifecycle', 'Sync & Warm Pool']] as const).map(([key, label]) => (
                  <button key={key} type="button" onClick={() => setFormTab(key)} className={`rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer border ${formTab === key ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/25' : 'text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 border-transparent'}`}>
                    {label}
                  </button>
                ))}
              </div>

              {formTab === 'general' && (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field label="Profile Name" required><Input mono required value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} placeholder="python-agent" /></Field>
                    <Field label="Rootfs Image" htmlFor="profile-image-input">
                      <Input id="profile-image-input" mono list="available-images" value={draft.image} onChange={(e) => setDraft({ ...draft, image: e.target.value })} placeholder="e.g. default or linux-demo" />
                      <datalist id="available-images">{images.map((im) => <option key={im.name} value={im.name} />)}</datalist>
                      {images.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {images.slice(0, 6).map((im) => (
                            <button key={im.name} type="button" onClick={() => setDraft({ ...draft, image: im.name })} className={`rounded border px-1.5 py-0.5 font-mono text-[10px] cursor-pointer ${draft.image === im.name ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300' : 'border-hairline text-slate-600 dark:text-slate-400 hover:border-emerald-500/40'}`}>
                              {im.name}
                            </button>
                          ))}
                        </div>
                      )}
                    </Field>
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field label="Storage Driver">
                      <Select mono value={draft.storage_driver} onChange={(e) => setDraft({ ...draft, storage_driver: e.target.value as StorageDriverKind })}>
                        <option value="auto">auto</option><option value="overlay">overlay</option><option value="vfs">vfs</option>
                      </Select>
                    </Field>
                    <Field label="Key Reference (KMS)">
                      <Input mono value={draft.key_ref ?? ''} onChange={(e) => setDraft({ ...draft, key_ref: e.target.value.trim() || null })} placeholder="optional KMS key_ref or vault://secret/kms/tenant#kek?encoding=base64" />
                    </Field>
                  </div>
                  <div className="flex flex-wrap gap-5 pt-1">
                    <CheckBox checked={draft.writable_rootfs} onChange={(v) => setDraft({ ...draft, writable_rootfs: v })} label="Writable Rootfs (OverlayFS upper)" />
                    <CheckBox checked={draft.encrypted} onChange={(v) => setDraft({ ...draft, encrypted: v })} label="Envelope-Encrypted Workspace (AES-256-GCM)" />
                  </div>
                </div>
              )}

              {formTab === 'resources' && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <Field label="cgroups v2 Mode">
                    <Select mono value={draft.limits.cgroup_mode} onChange={(e) => setLim({ cgroup_mode: e.target.value as CgroupMode })}>
                      <option value="auto">auto (best-effort)</option><option value="required">required (fail-closed)</option><option value="off">off (rlimit only)</option>
                    </Select>
                  </Field>
                  {numField('Memory Hard Limit (MiB)', toMb(draft.limits.memory_limit_bytes), (v) => setLim({ memory_limit_bytes: fromMb(v) }), { min: 1, placeholder: 'e.g. 512' })}
                  {numField('Memory Soft High (MiB)', toMb(draft.limits.memory_high_bytes), (v) => setLim({ memory_high_bytes: fromMb(v) }), { min: 1, placeholder: 'optional <= hard' })}
                  {numField('CPU Cores Quota', texts.cpuCores, (v) => setTxt({ cpuCores: v }), { step: '0.1', min: 0.05, max: 1024, placeholder: 'e.g. 0.5, 2.0' })}
                  {numField('CPU Weight (1..10000)', draft.limits.cpu_weight ?? '', (v) => setLim({ cpu_weight: v ? Number(v) : null }), { min: 1, max: 10000, placeholder: 'default 100' })}
                  {numField('Max PIDs (pids.max)', draft.limits.pids_max ?? '', (v) => setLim({ pids_max: v ? Number(v) : null }), { min: 1, placeholder: '256 (empty = ∞)' })}
                  {numField('Exec Timeout (ms)', draft.limits.timeout_ms, (v) => setLim({ timeout_ms: Number(v) || 30000 }), { min: 100 })}
                  {numField('Max Open Files (NOFILE)', draft.limits.max_open_files, (v) => setLim({ max_open_files: Number(v) || 512 }), { min: 16 })}
                  {numField('Storage Quota (MiB)', toMb(draft.limits.storage_quota_bytes), (v) => setLim({ storage_quota_bytes: fromMb(v) ?? 512 * 1048576 }), { min: 1 })}
                </div>
              )}

              {formTab === 'security' && (
                <div className="space-y-3">
                  <Field label="Allowed Commands Allowlist (comma-separated, empty = allow all)">
                    <Input mono value={texts.allowCmds} onChange={(e) => setTxt({ allowCmds: e.target.value })} placeholder="python3, git, curl" />
                  </Field>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field label="Network Policy">
                      <Select mono value={draft.network_policy} onChange={(e) => setDraft({ ...draft, network_policy: e.target.value as NetworkPolicy })}>
                        <option value="isolated">isolated (zero egress)</option>
                        <option value="cli_bound">cli_bound (kernel-verified Per-CLI NetGateway)</option>
                        <option value="host">host (unrestricted host network)</option>
                      </Select>
                    </Field>
                    {numField('Max Net Traffic / Exec (MiB)', draft.max_net_mb, (v) => setDraft({ ...draft, max_net_mb: Number(v) || 64 }), { min: 1 })}
                  </div>
                  <Field label={<>Per-CLI NetGateway Rules (one per line: <code>&lt;cli_path&gt;=&lt;rule1&gt;;&lt;rule2&gt;</code>)</>}>
                    <Textarea mono rows={4} value={texts.bindRules} onChange={(e) => setTxt({ bindRules: e.target.value })} placeholder="/usr/bin/curl=https://api.github.com;https://*.pypi.org" />
                  </Field>
                  <CheckBox checked={draft.allow_private_net} onChange={(v) => setDraft({ ...draft, allow_private_net: v })} className="text-amber-600 dark:text-amber-400" label={<span className="inline-flex items-center gap-1.5"><AlertTriangle className="h-3.5 w-3.5" /> Allow RFC1918 / loopback / private IPs (disables default SSRF guard)</span>} />
                </div>
              )}

              {formTab === 'lifecycle' && (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field label="Sync Strategy">
                      <Select mono value={draft.sync_strategy} onChange={(e) => setDraft({ ...draft, sync_strategy: e.target.value as SyncStrategy })}>
                        <option value="write_back">write_back (fast local + async checkpoint)</option>
                        <option value="write_through">write_through (sync on every mutation)</option>
                      </Select>
                    </Field>
                    {numField('Checkpoint Interval (secs)', draft.checkpoint_interval_secs, (v) => setDraft({ ...draft, checkpoint_interval_secs: Number(v) || 0 }), { min: 0 })}
                    {numField('Idle Auto-Hibernate TTL (secs, 0 = off)', draft.idle_ttl_secs, (v) => setDraft({ ...draft, idle_ttl_secs: Number(v) || 0 }), { min: 0 })}
                    {numField('Min Warm Pool Size', draft.min_warm_pool, (v) => setDraft({ ...draft, min_warm_pool: Number(v) || 0 }), { min: 0 })}
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field label="Default Env (KEY=VALUE per line)"><Textarea mono rows={4} value={texts.env} onChange={(e) => setTxt({ env: e.target.value })} placeholder="PYTHONUNBUFFERED=1" /></Field>
                    <Field label="Node Selector (KEY=VALUE per line)"><Textarea mono rows={4} value={texts.selector} onChange={(e) => setTxt({ selector: e.target.value })} placeholder="tier=gpu" /></Field>
                  </div>
                  <div className="pt-2 border-t border-hairline">
                    <MountsEditor value={draft.default_mounts ?? []} onChange={(mounts) => setDraft({ ...draft, default_mounts: mounts })} showPlaintextOption={draft.encrypted} />
                  </div>
                </div>
              )}
            </>
          )}

          <div className="flex items-center justify-end gap-2 pt-3 border-t border-hairline">
            <Btn onClick={() => setEditorOpen(false)}>Cancel</Btn>
            <Btn type="submit" variant="primary" size="md" disabled={saving}>{saving ? 'Saving…' : 'Save Profile'}</Btn>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!deleteTarget} onClose={() => setDeleteTarget(null)} onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete profile "${deleteTarget?.name ?? ''}"?`}
        description="Profiles referenced by active sandboxes or sandbox types cannot be deleted until dependents are removed."
        confirmLabel="Delete Profile" danger busy={deleting}
      />
    </div>
  );
}
