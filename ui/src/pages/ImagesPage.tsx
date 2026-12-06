import React, { useEffect, useState } from 'react';
import {
  Layers,
  Download,
  Lock,
  ChevronDown,
  ChevronRight,
  Search,
  CheckCircle2,
  AlertTriangle,
  Loader2,
  Trash2,
  XCircle,
} from 'lucide-react';
import { ApiError, api } from '../api/client';
import type { ImageManifest, ImagePullStreamEvent, PullImageRequest } from '../api/types';
import { usePolling } from '../state/polling';
import { useToast } from '../state/toast';
import { SlideOver, ConfirmModal } from '../components/SlideOver';
import { CopyButton } from '../components/CopyButton';
import { formatBytes, formatRelativeTime, shortDigest } from '../utils/format';

const OCI_PRESETS = [
  { label: 'Python 3.12 Slim', ref: 'oci://python:3.12-slim', alias: 'python-3.12' },
  { label: 'Node 22 Alpine', ref: 'oci://node:22-alpine', alias: 'node-22' },
  { label: 'Alpine 3.20', ref: 'oci://alpine:3.20', alias: 'alpine-3.20' },
];

export function ImagesPage() {
  const { tick, markUpdated } = usePolling();
  const { pushError, pushSuccess } = useToast();

  const [images, setImages] = useState<ImageManifest[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [pullOpen, setPullOpen] = useState(false);

  // Pull form state (credentials stay purely in memory and clear on close/completion)
  const [reference, setReference] = useState('');
  const [alias, setAlias] = useState('');
  const [platform, setPlatform] = useState('');
  const [showAuth, setShowAuth] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [registryToken, setRegistryToken] = useState('');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [maxUnpackedMb, setMaxUnpackedMb] = useState('2048');
  const [useBlobCache, setUseBlobCache] = useState(true);
  const [insecureHttp, setInsecureHttp] = useState(false);
  const [force, setForce] = useState(false);

  const [pulling, setPulling] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [pullPhase, setPullPhase] = useState<string>('');
  const [layerTotal, setLayerTotal] = useState(0);
  const [layerStates, setLayerStates] = useState<
    Record<number, { digest: string; status: string }>
  >({});
  const [pullError, setPullError] = useState<{ code: string; message: string; hint?: string } | null>(
    null,
  );
  const [lastPulled, setLastPulled] = useState<ImageManifest | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<ImageManifest | null>(null);
  const [forceDelete, setForceDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const load = async () => {
    try {
      const list = await api.listImages();
      setImages(list);
      markUpdated();
    } catch (err) {
      pushError('Failed to list images', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick]);

  useEffect(() => {
    if (!pulling) return;
    setElapsedSec(0);
    const id = window.setInterval(() => setElapsedSec((s) => s + 1), 1000);
    return () => window.clearInterval(id);
  }, [pulling]);

  const clearCredentials = () => {
    setUsername('');
    setPassword('');
    setRegistryToken('');
  };

  const closeDrawer = () => {
    if (pulling) return;
    clearCredentials();
    setPullError(null);
    setLastPulled(null);
    setPullPhase('');
    setLayerTotal(0);
    setLayerStates({});
    setPullOpen(false);
  };

  const handlePull = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reference.trim()) return;
    setPulling(true);
    setPullError(null);
    setLastPulled(null);
    setPullPhase('Connecting to registry…');
    setLayerTotal(0);
    setLayerStates({});
    try {
      const req: PullImageRequest = {
        reference: reference.trim(),
        use_blob_cache: useBlobCache,
        insecure_http: insecureHttp,
        force,
      };
      if (alias.trim()) req.name = alias.trim();
      if (platform.trim()) req.platform = platform.trim();
      if (username.trim()) req.username = username.trim();
      if (password) req.password = password;
      if (registryToken.trim()) req.registry_token = registryToken.trim();
      const maxMb = Number(maxUnpackedMb);
      if (Number.isFinite(maxMb) && maxMb > 0) req.max_unpacked_mb = maxMb;

      let completedManifest: ImageManifest | null = null;
      let streamErr: { code: string; message: string } | null = null;

      await api.pullImageStream(req, (ev: ImagePullStreamEvent) => {
        switch (ev.stage) {
          case 'resolving':
            setPullPhase(`Resolving manifest ${ev.reference} (${ev.platform})…`);
            break;
          case 'manifest_resolved':
            setLayerTotal(ev.layer_count);
            setPullPhase(
              `Resolved ${ev.layer_count} layer(s) (${ev.cached_layers} cached, ${ev.to_download_layers} to download)`,
            );
            break;
          case 'layer':
            setLayerTotal(ev.total);
            setLayerStates((prev) => ({
              ...prev,
              [ev.index]: { digest: ev.digest, status: ev.status },
            }));
            setPullPhase(`Layer ${ev.index + 1}/${ev.total}: ${ev.status}`);
            break;
          case 'publishing':
            setPullPhase(
              `Publishing '${ev.local_name}' (${ev.file_count} files, ${formatBytes(ev.total_bytes)})…`,
            );
            break;
          case 'completed':
            completedManifest = ev.manifest;
            setPullPhase('Completed');
            break;
          case 'error':
            streamErr = { code: ev.code, message: ev.message };
            break;
        }
      });

      clearCredentials();
      if (streamErr) {
        const errInfo = streamErr as { code: string; message: string };
        let hint: string | undefined;
        if (errInfo.code.includes('Conflict') || errInfo.message.includes('already exists')) {
          hint =
            'An image with this alias already exists. Enable "Overwrite existing (--force)" to replace it.';
        } else if (errInfo.code.includes('BadGateway') || errInfo.code.includes('Registry')) {
          hint =
            'Upstream registry rejected or timed out. Verify image reference, network egress, or private registry credentials.';
        }
        setPullError({ code: errInfo.code, message: errInfo.message, hint });
        return;
      }
      if (completedManifest) {
        const m = completedManifest as ImageManifest;
        setLastPulled(m);
        pushSuccess(
          'OCI image pulled & published',
          `${m.name} (${formatBytes(m.total_bytes)}, ${m.file_count} files)`,
        );
        await load();
      }
    } catch (err) {
      clearCredentials();
      if (err instanceof ApiError) {
        let hint: string | undefined;
        if (err.status === 409) {
          hint =
            'An image with this alias already exists. Enable "Overwrite existing (--force)" to replace it.';
        } else if (err.status === 502) {
          hint =
            'Upstream registry rejected or timed out. Verify image reference, network egress, or private registry credentials.';
        }
        setPullError({ code: err.code, message: err.message, hint });
      } else {
        setPullError({ code: 'PULL_FAILED', message: String(err) });
      }
    } finally {
      setPulling(false);
    }
  };

  const handleDelete = async (img: ImageManifest) => {
    setDeleting(true);
    try {
      await api.deleteImage(img.name, forceDelete);
      pushSuccess('Image deleted', `Image '${img.name}' removed.`);
      setDeleteTarget(null);
      setForceDelete(false);
      await load();
    } catch (err) {
      pushError('Delete image failed', err);
    } finally {
      setDeleting(false);
    }
  };

  const filtered = images.filter((im) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      im.name.toLowerCase().includes(q) ||
      (im.oci_reference ?? '').toLowerCase().includes(q) ||
      im.source.toLowerCase().includes(q) ||
      (im.digest ?? '').toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-full sm:w-80">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by alias, OCI ref, digest…"
            className="w-full rounded-lg border border-hairline bg-white dark:bg-[#12161f] pl-9 pr-3 py-1.5 text-xs focus:border-emerald-500 focus:outline-none"
          />
        </div>

        <button
          type="button"
          onClick={() => {
            setPullError(null);
            setLastPulled(null);
            setPullOpen(true);
          }}
          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer"
        >
          <Download className="h-3.5 w-3.5" />
          Pull OCI Image
        </button>
      </div>

      <div className="surface-card rounded-xl overflow-hidden">
        {loading && images.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">Loading images…</div>
        ) : filtered.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-500 space-y-2">
            <Layers className="mx-auto h-7 w-7 text-slate-400" />
            <div>No images found. Click &ldquo;Pull OCI Image&rdquo; to pull any Docker / OCI rootfs directly without Docker daemon.</div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pl-4 pr-2 font-medium w-8" />
                  <th className="py-2.5 pr-4 font-medium">Alias</th>
                  <th className="py-2.5 pr-4 font-medium">Source / OCI Reference</th>
                  <th className="py-2.5 pr-4 font-medium">Platform</th>
                  <th className="py-2.5 pr-4 font-medium">Size / Files</th>
                  <th className="py-2.5 pr-4 font-medium">Content Digest</th>
                  <th className="py-2.5 pr-4 font-medium">Created</th>
                  <th className="py-2.5 pr-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                {filtered.map((img) => {
                  const isOpen = !!expanded[img.name];
                  const isOci = Boolean(img.oci_reference);
                  const envEntries = Object.entries(img.default_env ?? {});
                  return (
                    <React.Fragment key={img.name}>
                      <tr className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                        <td className="py-2.5 pl-4 pr-2">
                          <button
                            type="button"
                            onClick={() =>
                              setExpanded((p) => ({ ...p, [img.name]: !p[img.name] }))
                            }
                            className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                            aria-label="Toggle image metadata"
                          >
                            {isOpen ? (
                              <ChevronDown className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </td>
                        <td className="py-2.5 pr-4 font-mono font-semibold">{img.name}</td>
                        <td className="py-2.5 pr-4">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`rounded px-1.5 py-0.5 text-[10px] font-medium uppercase ${
                                isOci
                                  ? 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border border-sky-500/25'
                                  : 'bg-slate-500/12 text-slate-600 dark:text-slate-300 border border-slate-500/20'
                              }`}
                            >
                              {isOci ? 'OCI' : img.source.split(':')[0]}
                            </span>
                            <span className="font-mono text-[11px] truncate max-w-xs">
                              {img.oci_reference ?? img.source}
                            </span>
                          </div>
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {img.oci_platform ?? img.arch}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11px]">
                          {formatBytes(img.total_bytes)}{' '}
                          <span className="text-slate-400">({img.file_count} files)</span>
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11px]">
                          {img.digest ? (
                            <span className="inline-flex items-center gap-1">
                              {shortDigest(img.digest, 12)}
                              <CopyButton value={img.digest} />
                            </span>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                          {formatRelativeTime(img.created_at)}
                        </td>
                        <td className="py-2.5 pr-4 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              setForceDelete(false);
                              setDeleteTarget(img);
                            }}
                            title={`Delete image ${img.name}`}
                            aria-label={`Delete image ${img.name}`}
                            className="rounded p-1.5 text-slate-400 hover:bg-rose-500/10 hover:text-rose-500 cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-slate-50/70 dark:bg-[#0e1219]">
                          <td colSpan={8} className="px-6 py-3">
                            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                              <div className="space-y-1 font-mono text-[11px]">
                                <div>
                                  <span className="text-slate-500">OCI Digest:</span>{' '}
                                  {img.oci_digest ?? '—'}
                                </div>
                                <div>
                                  <span className="text-slate-500">Default Workdir:</span>{' '}
                                  {img.oci_workdir ?? '/workspace'}
                                </div>
                                <div>
                                  <span className="text-slate-500">Full Digest:</span>{' '}
                                  <span className="break-all">{img.digest ?? '—'}</span>
                                </div>
                              </div>
                              <div>
                                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">
                                  Sanitized Default Env ({envEntries.length})
                                </div>
                                {envEntries.length === 0 ? (
                                  <div className="text-slate-400 text-[11px]">None</div>
                                ) : (
                                  <div className="flex flex-wrap gap-1.5">
                                    {envEntries.map(([k, v]) => (
                                      <span
                                        key={k}
                                        className="rounded border border-hairline bg-white dark:bg-[#12161f] px-1.5 py-0.5 font-mono text-[11px]"
                                      >
                                        {k}={v}
                                      </span>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Pull OCI Image Drawer */}
      <SlideOver
        open={pullOpen}
        onClose={closeDrawer}
        title="Pull OCI / Docker Image"
        subtitle="Daemonless OCI Registry v2 pull directly into rsandbox rootfs + optional Object Store publication (Admin-only)"
        widthClass="max-w-xl"
      >
        <form onSubmit={(e) => void handlePull(e)} className="space-y-4 text-xs">
          {/* Quick Presets */}
          <div>
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1.5">
              Quick Presets
            </div>
            <div className="flex flex-wrap gap-1.5">
              {OCI_PRESETS.map((p) => (
                <button
                  key={p.ref}
                  type="button"
                  onClick={() => {
                    setReference(p.ref);
                    setAlias(p.alias);
                  }}
                  className="rounded-lg border border-hairline px-2.5 py-1 text-[11px] hover:border-emerald-500/40 hover:bg-emerald-500/10 cursor-pointer"
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block font-medium mb-1">
              OCI Image Reference <span className="text-rose-500">*</span>
            </label>
            <input
              type="text"
              required
              value={reference}
              onChange={(e) => setReference(e.target.value)}
              placeholder="oci://python:3.12-slim or ghcr.io/org/tool:v1"
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-2 font-mono text-xs focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="block font-medium mb-1">Cluster Alias (--as)</label>
              <input
                type="text"
                value={alias}
                onChange={(e) => setAlias(e.target.value)}
                placeholder="auto-derived if empty"
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-2 font-mono text-xs focus:border-emerald-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">Target Platform</label>
              <select
                value={platform}
                onChange={(e) => setPlatform(e.target.value)}
                className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-2 font-mono text-xs focus:border-emerald-500 focus:outline-none"
              >
                <option value="">Auto (linux/host_arch)</option>
                <option value="linux/amd64">linux/amd64</option>
                <option value="linux/arm64">linux/arm64</option>
              </select>
            </div>
          </div>

          {/* Private Registry Auth */}
          <div className="rounded-xl border border-hairline overflow-hidden">
            <button
              type="button"
              onClick={() => setShowAuth((v) => !v)}
              className="flex w-full items-center justify-between px-3.5 py-2.5 text-left font-medium bg-slate-50/70 dark:bg-[#0e1219] cursor-pointer"
            >
              <span className="inline-flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-amber-500" />
                Private Registry Credentials (Memory-Only, Never Persisted)
              </span>
              {showAuth ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
            </button>
            {showAuth && (
              <div className="p-3.5 space-y-3 border-t border-hairline">
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">Username</label>
                    <input
                      type="text"
                      autoComplete="off"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">Password / PAT</label>
                    <input
                      type="password"
                      autoComplete="off"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs focus:border-emerald-500 focus:outline-none"
                    />
                  </div>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">
                    Or Registry Identity / Bearer Token
                  </label>
                  <input
                    type="password"
                    autoComplete="off"
                    value={registryToken}
                    onChange={(e) => setRegistryToken(e.target.value)}
                    placeholder="Optional alternative to username/password"
                    className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs focus:border-emerald-500 focus:outline-none"
                  />
                </div>
              </div>
            )}
          </div>

          {/* Advanced Options */}
          <div className="rounded-xl border border-hairline overflow-hidden">
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="flex w-full items-center justify-between px-3.5 py-2.5 text-left font-medium bg-slate-50/70 dark:bg-[#0e1219] cursor-pointer"
            >
              <span>Advanced Pull Settings</span>
              {showAdvanced ? (
                <ChevronDown className="h-4 w-4" />
              ) : (
                <ChevronRight className="h-4 w-4" />
              )}
            </button>
            {showAdvanced && (
              <div className="p-3.5 space-y-3 border-t border-hairline">
                <div>
                  <label className="block text-[11px] text-slate-500 mb-1">
                    Max Unpacked Rootfs Size (MiB, hard cap 8192)
                  </label>
                  <input
                    type="number"
                    min={16}
                    max={8192}
                    value={maxUnpackedMb}
                    onChange={(e) => setMaxUnpackedMb(e.target.value)}
                    className="w-40 rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 font-mono text-xs"
                  />
                </div>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={useBlobCache}
                    onChange={(e) => setUseBlobCache(e.target.checked)}
                  />
                  <span>Reuse local OCI layer blob cache</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={force}
                    onChange={(e) => setForce(e.target.checked)}
                  />
                  <span>Overwrite existing alias (--force)</span>
                </label>
                <label className="flex items-center gap-2 text-amber-600 dark:text-amber-400 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={insecureHttp}
                    onChange={(e) => setInsecureHttp(e.target.checked)}
                  />
                  <span>Allow plain HTTP registry (--insecure-http)</span>
                </label>
              </div>
            )}
          </div>

          {(pulling || Object.keys(layerStates).length > 0 || pullPhase) && !lastPulled && (
            <div className="rounded-xl border border-hairline bg-slate-50/80 dark:bg-[#0e1219] p-3 space-y-2.5">
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="font-medium flex items-center gap-1.5 min-w-0 truncate">
                  {pulling ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-500 shrink-0" />
                  ) : pullError ? (
                    <XCircle className="h-3.5 w-3.5 text-rose-500 shrink-0" />
                  ) : (
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500 shrink-0" />
                  )}
                  <span className="truncate">{pullPhase || 'Pulling…'}</span>
                </span>
                <span className="font-mono text-slate-500 shrink-0">{elapsedSec}s</span>
              </div>

              {layerTotal > 0 && (() => {
                const entries = Array.from({ length: layerTotal }, (_, i) => ({
                  index: i,
                  digest: layerStates[i]?.digest ?? '',
                  status: layerStates[i]?.status ?? 'pending',
                }));
                const doneCount = entries.filter((e) => e.status === 'unpacked').length;
                const pct = Math.min(100, Math.round((doneCount / layerTotal) * 100));
                return (
                  <div className="space-y-2">
                    <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                      <div
                        className="h-full bg-emerald-500 transition-all duration-300"
                        style={{ width: `${Math.max(pct, pulling ? 8 : pct)}%` }}
                      />
                    </div>
                    <div className="max-h-36 overflow-y-auto space-y-1 font-mono text-[10px]">
                      {entries.map((entry) => (
                        <div
                          key={entry.index}
                          className="flex items-center justify-between gap-2 rounded bg-white/70 dark:bg-[#12161f] px-2 py-1 border border-hairline"
                        >
                          <span className="text-slate-600 dark:text-slate-300 truncate">
                            #{entry.index + 1} {entry.digest ? shortDigest(entry.digest, 14) : '…'}
                          </span>
                          <span
                            className={`rounded px-1.5 py-0.5 uppercase ${
                              entry.status === 'unpacked'
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                : entry.status === 'cached' || entry.status === 'downloaded'
                                  ? 'bg-sky-500/15 text-sky-600 dark:text-sky-400'
                                  : entry.status === 'downloading' || entry.status === 'unpacking'
                                    ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                                    : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                            }`}
                          >
                            {entry.status}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })()}
            </div>
          )}

          {pullError && (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-rose-600 dark:text-rose-300 space-y-1">
              <div className="flex items-center gap-1.5 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{pullError.code}</span>
              </div>
              <div className="break-words">{pullError.message}</div>
              {pullError.hint && <div className="text-[11px] opacity-90 pt-1">{pullError.hint}</div>}
            </div>
          )}

          {lastPulled && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-emerald-700 dark:text-emerald-300 space-y-1">
              <div className="flex items-center gap-1.5 font-semibold">
                <CheckCircle2 className="h-4 w-4" />
                <span>Published {lastPulled.name}</span>
              </div>
              <div className="font-mono text-[11px]">
                {formatBytes(lastPulled.total_bytes)} · {lastPulled.file_count} files · digest{' '}
                {shortDigest(lastPulled.digest, 16)}
              </div>
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-hairline">
            <button
              type="button"
              disabled={pulling}
              onClick={closeDrawer}
              className="rounded-lg border border-hairline px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
            >
              Close
            </button>
            <button
              type="submit"
              disabled={pulling || !reference.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
            >
              {pulling ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  Pulling layers… ({elapsedSec}s)
                </>
              ) : (
                <>
                  <Download className="h-3.5 w-3.5" />
                  Pull &amp; Publish
                </>
              )}
            </button>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete image "${deleteTarget?.name ?? ''}"?`}
        description="Removes the rootfs image from local worker storage and cluster Object Storage. Profiles referencing this image block deletion unless Force is enabled."
        confirmLabel="Delete Image"
        danger
        busy={deleting}
        extra={
          <label className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={forceDelete}
              onChange={(e) => setForceDelete(e.target.checked)}
            />
            <span>Force delete even if referenced by profiles (?force=true)</span>
          </label>
        }
      />
    </div>
  );
}
