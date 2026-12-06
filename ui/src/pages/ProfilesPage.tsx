import React, { useEffect, useState } from 'react';
import {
  Sliders,
  Plus,
  Edit3,
  Trash2,
  Shield,
  Cpu,
  Lock,
  Code2,
  ListChecks,
  AlertTriangle,
  RefreshCw,
} from 'lucide-react';
import { api, describeError, isAbortError } from '../api/client';
import type {
  CgroupMode,
  ImageManifest,
  NetworkPolicy,
  SandboxProfile,
  StorageDriverKind,
  SyncStrategy,
} from '../api/types';
import { usePolling } from '../state/polling';
import { useToast } from '../state/toast';
import { SlideOver, ConfirmModal } from '../components/SlideOver';
import { MountsEditor, cleanVolumeMounts } from '../components/MountsEditor';
import { formatBytes, formatCpuCores, formatRelativeTime } from '../utils/format';
import { formatKvLines, parseKvLines } from '../utils/kv';

function defaultProfile(imageName = 'default'): SandboxProfile {
  return {
    name: '',
    image: imageName,
    writable_rootfs: false,
    storage_driver: 'auto',
    allow_cmds: null,
    network_policy: 'isolated',
    bind_cli_net: [],
    max_net_mb: 64,
    allow_private_net: false,
    limits: {
      timeout_ms: 30_000,
      max_output_bytes: 1024 * 1024,
      max_file_size_bytes: 128 * 1024 * 1024,
      max_open_files: 512,
      memory_limit_bytes: 512 * 1024 * 1024,
      storage_quota_bytes: 512 * 1024 * 1024,
      memory_high_bytes: null,
      memory_swap_max_bytes: null,
      address_space_limit_bytes: null,
      cpu_quota_us: 100_000,
      cpu_period_us: 100_000,
      cpu_weight: null,
      pids_max: 256,
      cgroup_mode: 'auto',
    },
    encrypted: false,
    key_ref: null,
    sync_strategy: 'write_back',
    checkpoint_interval_secs: 30,
    idle_ttl_secs: 300,
    min_warm_pool: 0,
    env: {},
    default_mounts: [],
    node_selector: {},
  };
}

export function ProfilesPage() {
  const { tick, markUpdated, triggerRefresh, reportReachabilityFailure, reportReachabilitySuccess } =
    usePolling();
  const { pushError, pushSuccess } = useToast();

  const [profiles, setProfiles] = useState<SandboxProfile[]>([]);
  const [images, setImages] = useState<ImageManifest[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [editorOpen, setEditorOpen] = useState(false);
  const [editorMode, setEditorMode] = useState<'form' | 'json'>('form');
  const [formTab, setFormTab] = useState<'general' | 'resources' | 'security' | 'lifecycle'>(
    'general',
  );
  const [draft, setDraft] = useState<SandboxProfile>(defaultProfile());
  const [rawJson, setRawJson] = useState('');
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [allowCmdsText, setAllowCmdsText] = useState('');
  const [bindRulesText, setBindRulesText] = useState('');
  const [envText, setEnvText] = useState('');
  const [selectorText, setSelectorText] = useState('');
  const [cpuCoresText, setCpuCoresText] = useState('1');
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<SandboxProfile | null>(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    const ac = new AbortController();
    const load = async () => {
      try {
        const [pList, iList] = await Promise.all([
          api.listProfiles(ac.signal),
          api.listImages(ac.signal).catch(() => [] as ImageManifest[]),
        ]);
        if (ac.signal.aborted) return;
        setProfiles(pList);
        setImages(iList);
        setLoadError(null);
        markUpdated();
        reportReachabilitySuccess();
      } catch (err) {
        if (ac.signal.aborted || isAbortError(err)) return;
        setLoadError(describeError(err));
        reportReachabilityFailure(err);
        pushError('Failed to load profiles', err, 'profiles-load-error');
      } finally {
        if (!ac.signal.aborted) setLoading(false);
      }
    };
    void load();
    return () => ac.abort();
  }, [tick, markUpdated, pushError, reportReachabilityFailure, reportReachabilitySuccess]);

  const openEditor = (existing?: SandboxProfile) => {
    const p = existing
      ? structuredClone(existing)
      : defaultProfile(images[0]?.name ?? 'default');
    setDraft(p);
    setAllowCmdsText(p.allow_cmds ? p.allow_cmds.join(', ') : '');
    setBindRulesText((p.bind_cli_net ?? []).join('\n'));
    setEnvText(formatKvLines(p.env));
    setSelectorText(formatKvLines(p.node_selector));
    const cores =
      p.limits.cpu_quota_us && p.limits.cpu_period_us
        ? String(Number((p.limits.cpu_quota_us / p.limits.cpu_period_us).toFixed(2)))
        : '';
    setCpuCoresText(cores);
    setRawJson(JSON.stringify(p, null, 2));
    setJsonError(null);
    setEditorMode('form');
    setFormTab('general');
    setEditorOpen(true);
  };

  const buildDraftFromForm = (): SandboxProfile => {
    const allowList = allowCmdsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const bindRules = bindRulesText
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    const period = draft.limits.cpu_period_us || 100_000;
    const coresNum = cpuCoresText.trim() ? Number(cpuCoresText.trim()) : null;
    const cpuQuota =
      coresNum !== null && Number.isFinite(coresNum) && coresNum > 0
        ? Math.max(1000, Math.round(coresNum * period))
        : null;

    return {
      ...draft,
      name: draft.name.trim(),
      image: draft.image.trim() || 'default',
      allow_cmds: allowList.length > 0 ? allowList : null,
      bind_cli_net: bindRules,
      env: parseKvLines(envText),
      node_selector: parseKvLines(selectorText),
      default_mounts: cleanVolumeMounts(draft.default_mounts ?? []),
      limits: {
        ...draft.limits,
        cpu_period_us: period,
        cpu_quota_us: cpuQuota,
      },
    };
  };

  const switchMode = (next: 'form' | 'json') => {
    if (next === editorMode) return;
    if (next === 'json') {
      const built = buildDraftFromForm();
      setDraft(built);
      setRawJson(JSON.stringify(built, null, 2));
      setJsonError(null);
      setEditorMode('json');
    } else {
      try {
        const parsed = JSON.parse(rawJson) as SandboxProfile;
        setDraft(parsed);
        setAllowCmdsText(parsed.allow_cmds ? parsed.allow_cmds.join(', ') : '');
        setBindRulesText((parsed.bind_cli_net ?? []).join('\n'));
        setEnvText(formatKvLines(parsed.env));
        setSelectorText(formatKvLines(parsed.node_selector));
        const cores =
          parsed.limits?.cpu_quota_us && parsed.limits?.cpu_period_us
            ? String(
                Number((parsed.limits.cpu_quota_us / parsed.limits.cpu_period_us).toFixed(2)),
              )
            : '';
        setCpuCoresText(cores);
        setJsonError(null);
        setEditorMode('form');
      } catch (e) {
        setJsonError(e instanceof Error ? e.message : 'Invalid JSON');
      }
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    let payload: SandboxProfile;
    if (editorMode === 'json') {
      try {
        payload = JSON.parse(rawJson) as SandboxProfile;
      } catch (err) {
        setJsonError(err instanceof Error ? err.message : 'Invalid JSON');
        return;
      }
    } else {
      payload = buildDraftFromForm();
    }

    if (!payload.name?.trim()) {
      pushError('Validation failed', 'Profile name is required');
      return;
    }

    // Mirror ResourceLimits::validate()
    if (
      payload.limits?.memory_high_bytes &&
      payload.limits?.memory_limit_bytes &&
      payload.limits.memory_high_bytes > payload.limits.memory_limit_bytes
    ) {
      pushError('Validation failed', 'memory_high_bytes cannot exceed memory_limit_bytes');
      return;
    }

    setSaving(true);
    try {
      await api.upsertProfile(payload);
      pushSuccess('Profile saved', `Profile '${payload.name}' upserted.`);
      setEditorOpen(false);
      triggerRefresh();
    } catch (err) {
      pushError('Failed to save profile', err);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (prof: SandboxProfile) => {
    setDeleting(true);
    try {
      await api.deleteProfile(prof.name);
      pushSuccess('Profile deleted', `Profile '${prof.name}' removed.`);
      setDeleteTarget(null);
      triggerRefresh();
    } catch (err) {
      pushError('Delete profile failed', err);
    } finally {
      setDeleting(false);
    }
  };

  const toMb = (b?: number | null) => (b ? String(Math.round(b / (1024 * 1024))) : '');
  const fromMb = (s: string) => {
    const n = Number(s.trim());
    return s.trim() && Number.isFinite(n) && n > 0 ? Math.round(n * 1024 * 1024) : null;
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Reusable sandbox security, cgroups v2 resource limits, Per-CLI NetGateway rules, and
          warm-pool policy templates.
        </p>
        <button
          type="button"
          onClick={() => openEditor()}
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer shrink-0"
        >
          <Plus className="h-3.5 w-3.5" />
          New Profile
        </button>
      </div>

      {loadError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-300 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span className="break-words">{loadError}</span>
          </div>
          <button
            type="button"
            onClick={triggerRefresh}
            className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1 font-medium text-white hover:bg-rose-500 cursor-pointer shrink-0"
          >
            <RefreshCw className="h-3 w-3" />
            Retry
          </button>
        </div>
      )}

      {loading && profiles.length === 0 ? (
        <div className="surface-card rounded-xl p-8 text-center text-xs text-slate-500">
          Loading profiles…
        </div>
      ) : profiles.length === 0 ? (
        <div className="surface-card rounded-xl p-10 text-center text-xs text-slate-500 space-y-2">
          <Sliders className="mx-auto h-7 w-7 text-slate-400" />
          <div>No profiles defined yet. Create a profile to launch sandboxes.</div>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {profiles.map((p) => (
            <div key={p.name} className="surface-card rounded-xl p-4 flex flex-col justify-between gap-3">
              <div>
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-sm font-semibold">{p.name}</span>
                      {p.encrypted && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-indigo-500/12 border border-indigo-500/25 px-2 py-0.5 text-[10px] font-medium text-indigo-600 dark:text-indigo-300">
                          <Lock className="h-2.5 w-2.5" /> Encrypted
                        </span>
                      )}
                      <span className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-300">
                        img:{p.image}
                      </span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500 font-mono">
                      sync={p.sync_strategy} · idle_ttl={p.idle_ttl_secs}s · warm_pool=
                      {p.min_warm_pool}
                      {p.updated_at ? ` · updated ${formatRelativeTime(p.updated_at)}` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => openEditor(p)}
                      className="rounded-lg border border-hairline p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                      title="Edit profile"
                    >
                      <Edit3 className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeleteTarget(p)}
                      className="rounded-lg border border-hairline p-1.5 text-slate-500 hover:bg-rose-500/10 hover:text-rose-500 hover:border-rose-500/30 cursor-pointer"
                      title="Delete profile"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] font-mono">
                  <div className="surface-subtle rounded-lg px-2.5 py-1.5 flex items-center justify-between">
                    <span className="text-slate-500 inline-flex items-center gap-1">
                      <Cpu className="h-3 w-3 text-cyan-500" /> cgroup ({p.limits.cgroup_mode})
                    </span>
                    <span>
                      {p.limits.memory_limit_bytes
                        ? formatBytes(p.limits.memory_limit_bytes)
                        : 'RAM ∞'}{' '}
                      / {formatCpuCores(p.limits.cpu_quota_us, p.limits.cpu_period_us)}
                    </span>
                  </div>
                  <div className="surface-subtle rounded-lg px-2.5 py-1.5 flex items-center justify-between">
                    <span className="text-slate-500 inline-flex items-center gap-1">
                      <Shield className="h-3 w-3 text-emerald-500" /> Network
                    </span>
                    <span>
                      {p.network_policy}
                      {p.bind_cli_net.length > 0 ? ` (${p.bind_cli_net.length} rules)` : ''}
                    </span>
                  </div>
                </div>

                <div className="mt-2 flex flex-wrap gap-1.5 text-[10px] font-mono text-slate-500 dark:text-slate-400">
                  <span className="rounded border border-hairline px-1.5 py-0.5">
                    pids_max={p.limits.pids_max ?? '∞'}
                  </span>
                  <span className="rounded border border-hairline px-1.5 py-0.5">
                    timeout={p.limits.timeout_ms}ms
                  </span>
                  <span className="rounded border border-hairline px-1.5 py-0.5">
                    rootfs={p.writable_rootfs ? `rw(${p.storage_driver})` : 'ro'}
                  </span>
                  {p.allow_cmds && p.allow_cmds.length > 0 && (
                    <span className="rounded border border-hairline px-1.5 py-0.5">
                      allow_cmds={p.allow_cmds.join(',')}
                    </span>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Profile Builder SlideOver */}
      <SlideOver
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        title={draft.name ? `Edit Profile: ${draft.name}` : 'Create Sandbox Profile'}
        subtitle="Configure isolation, cgroups v2 hard resource limits, Per-CLI NetGateway rules, and sync strategy"
        widthClass="max-w-2xl"
      >
        <form onSubmit={(e) => void handleSave(e)} className="space-y-4 text-xs">
          {/* Structured vs Raw JSON switch */}
          <div className="flex items-center justify-between border-b border-hairline pb-3">
            <div className="inline-flex rounded-lg border border-hairline p-0.5 bg-slate-50 dark:bg-[#0b0d12]">
              <button
                type="button"
                onClick={() => switchMode('form')}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer ${
                  editorMode === 'form'
                    ? 'bg-white dark:bg-[#181e2a] shadow-sm text-emerald-600 dark:text-emerald-300'
                    : 'text-slate-500'
                }`}
              >
                <ListChecks className="h-3.5 w-3.5" />
                Guided Form
              </button>
              <button
                type="button"
                onClick={() => switchMode('json')}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer ${
                  editorMode === 'json'
                    ? 'bg-white dark:bg-[#181e2a] shadow-sm text-emerald-600 dark:text-emerald-300'
                    : 'text-slate-500'
                }`}
              >
                <Code2 className="h-3.5 w-3.5" />
                Raw JSON
              </button>
            </div>
          </div>

          {editorMode === 'json' ? (
            <div className="space-y-2">
              <textarea
                rows={24}
                value={rawJson}
                onChange={(e) => setRawJson(e.target.value)}
                spellCheck={false}
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-3 font-mono text-xs leading-relaxed focus:border-emerald-500 focus:outline-none"
              />
              {jsonError && (
                <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-rose-500">
                  JSON Error: {jsonError}
                </div>
              )}
            </div>
          ) : (
            <>
              {/* Sub-tabs */}
              <div className="flex flex-wrap gap-1 border-b border-hairline pb-2">
                {(
                  [
                    ['general', 'General & Storage'],
                    ['resources', 'Resources (cgroups v2)'],
                    ['security', 'Security & Network'],
                    ['lifecycle', 'Sync & Warm Pool'],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setFormTab(key)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium cursor-pointer ${
                      formTab === key
                        ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25'
                        : 'text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 border border-transparent'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              {formTab === 'general' && (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label className="block font-medium mb-1">
                        Profile Name <span className="text-rose-500">*</span>
                      </label>
                      <input
                        type="text"
                        required
                        value={draft.name}
                        onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                        placeholder="python-agent"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label htmlFor="profile-image-input" className="block font-medium mb-1">
                        Rootfs Image
                      </label>
                      <input
                        id="profile-image-input"
                        type="text"
                        list="available-images"
                        value={draft.image}
                        onChange={(e) => setDraft({ ...draft, image: e.target.value })}
                        placeholder="e.g. default or linux-demo"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      />
                      <datalist id="available-images">
                        {images.map((im) => (
                          <option key={im.name} value={im.name} />
                        ))}
                      </datalist>
                      {images.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {images.slice(0, 6).map((im) => (
                            <button
                              key={im.name}
                              type="button"
                              onClick={() => setDraft({ ...draft, image: im.name })}
                              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] cursor-pointer ${
                                draft.image === im.name
                                  ? 'border-emerald-500/40 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                                  : 'border-hairline text-slate-600 dark:text-slate-400 hover:border-emerald-500/40'
                              }`}
                            >
                              {im.name}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label className="block font-medium mb-1">Storage Driver</label>
                      <select
                        value={draft.storage_driver}
                        onChange={(e) =>
                          setDraft({ ...draft, storage_driver: e.target.value as StorageDriverKind })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      >
                        <option value="auto">auto</option>
                        <option value="overlay">overlay</option>
                        <option value="vfs">vfs</option>
                      </select>
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Key Reference (KMS)</label>
                      <input
                        type="text"
                        value={draft.key_ref ?? ''}
                        onChange={(e) =>
                          setDraft({ ...draft, key_ref: e.target.value.trim() || null })
                        }
                        placeholder="optional KMS key_ref"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      />
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-5 pt-1">
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={draft.writable_rootfs}
                        onChange={(e) =>
                          setDraft({ ...draft, writable_rootfs: e.target.checked })
                        }
                      />
                      <span>Writable Rootfs (OverlayFS upper)</span>
                    </label>
                    <label className="flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={draft.encrypted}
                        onChange={(e) => setDraft({ ...draft, encrypted: e.target.checked })}
                      />
                      <span>Envelope-Encrypted Workspace (AES-256-GCM)</span>
                    </label>
                  </div>
                </div>
              )}

              {formTab === 'resources' && (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div>
                      <label className="block font-medium mb-1">cgroups v2 Mode</label>
                      <select
                        value={draft.limits.cgroup_mode}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            limits: {
                              ...draft.limits,
                              cgroup_mode: e.target.value as CgroupMode,
                            },
                          })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      >
                        <option value="auto">auto (best-effort)</option>
                        <option value="required">required (fail-closed)</option>
                        <option value="off">off (rlimit only)</option>
                      </select>
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Memory Hard Limit (MiB)</label>
                      <input
                        type="number"
                        min={1}
                        value={toMb(draft.limits.memory_limit_bytes)}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            limits: {
                              ...draft.limits,
                              memory_limit_bytes: fromMb(e.target.value),
                            },
                          })
                        }
                        placeholder="e.g. 512"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Memory Soft High (MiB)</label>
                      <input
                        type="number"
                        min={1}
                        value={toMb(draft.limits.memory_high_bytes)}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            limits: {
                              ...draft.limits,
                              memory_high_bytes: fromMb(e.target.value),
                            },
                          })
                        }
                        placeholder="optional <= hard"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div>
                      <label className="block font-medium mb-1">CPU Cores Quota</label>
                      <input
                        type="number"
                        step="0.1"
                        min={0.05}
                        max={1024}
                        value={cpuCoresText}
                        onChange={(e) => setCpuCoresText(e.target.value)}
                        placeholder="e.g. 0.5, 2.0"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium mb-1">CPU Weight (1..10000)</label>
                      <input
                        type="number"
                        min={1}
                        max={10000}
                        value={draft.limits.cpu_weight ?? ''}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            limits: {
                              ...draft.limits,
                              cpu_weight: e.target.value ? Number(e.target.value) : null,
                            },
                          })
                        }
                        placeholder="default 100"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Max PIDs (pids.max)</label>
                      <input
                        type="number"
                        min={1}
                        value={draft.limits.pids_max ?? ''}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            limits: {
                              ...draft.limits,
                              pids_max: e.target.value ? Number(e.target.value) : null,
                            },
                          })
                        }
                        placeholder="256 (empty = ∞)"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <div>
                      <label className="block font-medium mb-1">Exec Timeout (ms)</label>
                      <input
                        type="number"
                        min={100}
                        value={draft.limits.timeout_ms}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            limits: { ...draft.limits, timeout_ms: Number(e.target.value) || 30000 },
                          })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Max Open Files (NOFILE)</label>
                      <input
                        type="number"
                        min={16}
                        value={draft.limits.max_open_files}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            limits: {
                              ...draft.limits,
                              max_open_files: Number(e.target.value) || 512,
                            },
                          })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Storage Quota (MiB)</label>
                      <input
                        type="number"
                        min={1}
                        value={toMb(draft.limits.storage_quota_bytes)}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            limits: {
                              ...draft.limits,
                              storage_quota_bytes:
                                fromMb(e.target.value) ?? 512 * 1024 * 1024,
                            },
                          })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono"
                      />
                    </div>
                  </div>
                </div>
              )}

              {formTab === 'security' && (
                <div className="space-y-3">
                  <div>
                    <label className="block font-medium mb-1">
                      Allowed Commands Allowlist (comma-separated, empty = allow all)
                    </label>
                    <input
                      type="text"
                      value={allowCmdsText}
                      onChange={(e) => setAllowCmdsText(e.target.value)}
                      placeholder="python3, git, curl"
                      className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label className="block font-medium mb-1">Network Policy</label>
                      <select
                        value={draft.network_policy}
                        onChange={(e) =>
                          setDraft({ ...draft, network_policy: e.target.value as NetworkPolicy })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      >
                        <option value="isolated">isolated (zero egress)</option>
                        <option value="cli_bound">cli_bound (kernel-verified Per-CLI NetGateway)</option>
                        <option value="host">host (unrestricted host network)</option>
                      </select>
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Max Net Traffic / Exec (MiB)</label>
                      <input
                        type="number"
                        min={1}
                        value={draft.max_net_mb}
                        onChange={(e) =>
                          setDraft({ ...draft, max_net_mb: Number(e.target.value) || 64 })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="block font-medium mb-1">
                      Per-CLI NetGateway Rules (one per line:{' '}
                      <code>&lt;cli_path&gt;=&lt;rule1&gt;;&lt;rule2&gt;</code>)
                    </label>
                    <textarea
                      rows={4}
                      value={bindRulesText}
                      onChange={(e) => setBindRulesText(e.target.value)}
                      placeholder="/usr/bin/curl=https://api.github.com;https://*.pypi.org"
                      className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2.5 font-mono text-xs"
                    />
                  </div>

                  <label className="flex items-center gap-2 text-amber-600 dark:text-amber-400 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={draft.allow_private_net}
                      onChange={(e) =>
                        setDraft({ ...draft, allow_private_net: e.target.checked })
                      }
                    />
                    <AlertTriangle className="h-3.5 w-3.5" />
                    <span>Allow RFC1918 / loopback / private IPs (disables default SSRF guard)</span>
                  </label>
                </div>
              )}

              {formTab === 'lifecycle' && (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label className="block font-medium mb-1">Sync Strategy</label>
                      <select
                        value={draft.sync_strategy}
                        onChange={(e) =>
                          setDraft({ ...draft, sync_strategy: e.target.value as SyncStrategy })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      >
                        <option value="write_back">write_back (fast local + async checkpoint)</option>
                        <option value="write_through">write_through (sync on every mutation)</option>
                      </select>
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Checkpoint Interval (secs)</label>
                      <input
                        type="number"
                        min={0}
                        value={draft.checkpoint_interval_secs}
                        onChange={(e) =>
                          setDraft({
                            ...draft,
                            checkpoint_interval_secs: Number(e.target.value) || 0,
                          })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Idle Auto-Hibernate TTL (secs, 0 = off)</label>
                      <input
                        type="number"
                        min={0}
                        value={draft.idle_ttl_secs}
                        onChange={(e) =>
                          setDraft({ ...draft, idle_ttl_secs: Number(e.target.value) || 0 })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Min Warm Pool Size</label>
                      <input
                        type="number"
                        min={0}
                        value={draft.min_warm_pool}
                        onChange={(e) =>
                          setDraft({ ...draft, min_warm_pool: Number(e.target.value) || 0 })
                        }
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-1.5 font-mono"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <div>
                      <label className="block font-medium mb-1">Default Env (KEY=VALUE per line)</label>
                      <textarea
                        rows={4}
                        value={envText}
                        onChange={(e) => setEnvText(e.target.value)}
                        placeholder="PYTHONUNBUFFERED=1"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2.5 font-mono text-xs"
                      />
                    </div>
                    <div>
                      <label className="block font-medium mb-1">Node Selector (KEY=VALUE per line)</label>
                      <textarea
                        rows={4}
                        value={selectorText}
                        onChange={(e) => setSelectorText(e.target.value)}
                        placeholder="tier=gpu"
                        className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2.5 font-mono text-xs"
                      />
                    </div>
                  </div>

                  <div className="pt-2 border-t border-hairline">
                    <MountsEditor
                      value={draft.default_mounts ?? []}
                      onChange={(mounts) => setDraft({ ...draft, default_mounts: mounts })}
                      showPlaintextOption={draft.encrypted}
                    />
                  </div>
                </div>
              )}
            </>
          )}

          <div className="flex items-center justify-end gap-2 pt-3 border-t border-hairline">
            <button
              type="button"
              onClick={() => setEditorOpen(false)}
              className="rounded-lg border border-hairline px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="rounded-lg bg-emerald-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
            >
              {saving ? 'Saving…' : 'Save Profile'}
            </button>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete profile "${deleteTarget?.name ?? ''}"?`}
        description="Profiles referenced by active sandboxes or sandbox types cannot be deleted until dependents are removed."
        confirmLabel="Delete Profile"
        danger
        busy={deleting}
      />
    </div>
  );
}
