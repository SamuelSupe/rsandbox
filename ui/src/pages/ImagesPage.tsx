import React, { useEffect, useRef, useState } from 'react';
import { Layers, Download, Lock, ChevronDown, ChevronRight, CheckCircle2, AlertTriangle, Loader2, Trash2, XCircle } from 'lucide-react';
import { ApiError, api, isAbortError } from '../api/client';
import type { ImageManifest, ImagePullStreamEvent, PullImageRequest } from '../api/types';
import { usePolledData } from '../hooks/usePolled';
import { useAuth } from '../state/auth';
import { useToast } from '../state/toast';
import { SlideOver, ConfirmModal } from '../components/SlideOver';
import { CopyButton } from '../components/CopyButton';
import { Badge, Btn, Card, CheckBox, Collapsible, EmptyState, Field, Input, PageHeader, ProgressBar, SearchInput, Select } from '../components/ui';
import { formatBytes, formatRelativeTime, shortDigest } from '../utils/format';

const OCI_PRESETS = [
  { label: 'Python 3.12 Slim', ref: 'oci://python:3.12-slim', alias: 'python-3.12' },
  { label: 'Node 22 Alpine', ref: 'oci://node:22-alpine', alias: 'node-22' },
  { label: 'Alpine 3.20', ref: 'oci://alpine:3.20', alias: 'alpine-3.20' },
];

const EMPTY_PULL = {
  reference: '', alias: '', platform: '', username: '', password: '', registryToken: '',
  maxUnpackedMb: '2048', useBlobCache: true, insecureHttp: false, force: false,
};

function pullHint(code: string, message: string, status?: number): string | undefined {
  if (status === 409 || code.includes('Conflict') || message.includes('already exists')) {
    return 'An image with this alias already exists. Enable "Overwrite existing (--force)" to replace it.';
  }
  if (status === 502 || code.includes('BadGateway') || code.includes('Registry')) {
    return 'Upstream registry rejected or timed out. Verify image reference, network egress, or private registry credentials.';
  }
  return undefined;
}

export function ImagesPage() {
  const { isAdmin } = useAuth();
  const { pushError, pushSuccess } = useToast();
  const { data: images, loading, reload } = usePolledData((sig) => api.listImages(sig), {
    initial: [] as ImageManifest[], errorTitle: 'Failed to list images', dedupeKey: 'images-load',
  });

  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [pullOpen, setPullOpen] = useState(false);
  const [form, setForm] = useState(EMPTY_PULL);
  const [showAuth, setShowAuth] = useState(false);
  const [showAdv, setShowAdv] = useState(false);

  const [pulling, setPulling] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const [pullPhase, setPullPhase] = useState('');
  const [layerTotal, setLayerTotal] = useState(0);
  const [layers, setLayers] = useState<Record<number, { digest: string; status: string }>>({});
  const [pullError, setPullError] = useState<{ code: string; message: string; hint?: string } | null>(null);
  const [lastPulled, setLastPulled] = useState<ImageManifest | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<ImageManifest | null>(null);
  const [forceDelete, setForceDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const pullAbortRef = useRef<AbortController | null>(null);

  useEffect(() => () => { pullAbortRef.current?.abort(); }, []);

  useEffect(() => {
    if (!pulling) return;
    setElapsedSec(0);
    const id = window.setInterval(() => setElapsedSec((s) => s + 1), 1000);
    return () => window.clearInterval(id);
  }, [pulling]);

  const setF = <K extends keyof typeof EMPTY_PULL>(k: K, v: (typeof EMPTY_PULL)[K]) => setForm((p) => ({ ...p, [k]: v }));
  const clearCreds = () => setForm((p) => ({ ...p, username: '', password: '', registryToken: '' }));

  const closeDrawer = () => {
    if (pulling) return;
    clearCreds();
    setPullError(null); setLastPulled(null); setPullPhase(''); setLayerTotal(0); setLayers({});
    setPullOpen(false);
  };

  const handlePull = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.reference.trim()) return;
    pullAbortRef.current?.abort();
    const ac = (pullAbortRef.current = new AbortController());
    setPulling(true); setPullError(null); setLastPulled(null); setPullPhase('Connecting to registry…'); setLayerTotal(0); setLayers({});
    try {
      const req: PullImageRequest = {
        reference: form.reference.trim(), use_blob_cache: form.useBlobCache, insecure_http: form.insecureHttp, force: form.force,
        ...(form.alias.trim() ? { name: form.alias.trim() } : {}),
        ...(form.platform.trim() ? { platform: form.platform.trim() } : {}),
        ...(form.username.trim() ? { username: form.username.trim() } : {}),
        ...(form.password ? { password: form.password } : {}),
        ...(form.registryToken.trim() ? { registry_token: form.registryToken.trim() } : {}),
      };
      const maxMb = Number(form.maxUnpackedMb);
      if (Number.isFinite(maxMb) && maxMb > 0) req.max_unpacked_mb = maxMb;

      let completed: ImageManifest | null = null;
      let streamErr: { code: string; message: string } | null = null;
      await api.pullImageStream(req, (ev: ImagePullStreamEvent) => {
        if (ac.signal.aborted) return;
        if (ev.stage === 'resolving') setPullPhase(`Resolving manifest ${ev.reference} (${ev.platform})…`);
        else if (ev.stage === 'manifest_resolved') {
          setLayerTotal(ev.layer_count);
          setPullPhase(`Resolved ${ev.layer_count} layer(s) (${ev.cached_layers} cached, ${ev.to_download_layers} to download)`);
        } else if (ev.stage === 'layer') {
          setLayerTotal(ev.total);
          setLayers((prev) => ({ ...prev, [ev.index]: { digest: ev.digest, status: ev.status } }));
          setPullPhase(`Layer ${ev.index + 1}/${ev.total}: ${ev.status}`);
        } else if (ev.stage === 'publishing') setPullPhase(`Publishing '${ev.local_name}' (${ev.file_count} files, ${formatBytes(ev.total_bytes)})…`);
        else if (ev.stage === 'completed') { completed = ev.manifest; setPullPhase('Completed'); }
        else if (ev.stage === 'error') streamErr = { code: ev.code, message: ev.message };
      }, ac.signal);

      if (ac.signal.aborted) return;
      clearCreds();
      if (streamErr) {
        const { code, message } = streamErr as { code: string; message: string };
        setPullError({ code, message, hint: pullHint(code, message) });
        return;
      }
      if (completed) {
        const m = completed as ImageManifest;
        setLastPulled(m);
        pushSuccess('OCI image pulled & published', `${m.name} (${formatBytes(m.total_bytes)}, ${m.file_count} files)`);
        reload();
        return;
      }
      setPullError({
        code: 'STREAM_INCOMPLETE',
        message: 'Image pull stream ended unexpectedly before receiving a completed or error event.',
      });
    } catch (err) {
      if (ac.signal.aborted || isAbortError(err)) return;
      clearCreds();
      setPullError(err instanceof ApiError
        ? { code: err.code, message: err.message, hint: pullHint(err.code, err.message, err.status) }
        : { code: 'PULL_FAILED', message: err instanceof Error ? err.message : String(err) });
    } finally {
      if (pullAbortRef.current === ac) {
        pullAbortRef.current = null;
        setPulling(false);
      }
    }
  };

  const handleDelete = async (img: ImageManifest) => {
    setDeleting(true);
    try {
      await api.deleteImage(img.name, forceDelete);
      pushSuccess('Image deleted', `Image '${img.name}' removed.`);
      setDeleteTarget(null); setForceDelete(false); reload();
    } catch (err) { pushError('Delete image failed', err); }
    finally { setDeleting(false); }
  };

  const q = search.trim().toLowerCase();
  const filtered = q ? images.filter((im) => [im.name, im.oci_reference ?? '', im.source, im.digest ?? ''].some((s) => s.toLowerCase().includes(q))) : images;

  return (
    <div className="space-y-4">
      <PageHeader
        left={<SearchInput value={search} onChange={setSearch} placeholder="Filter by alias, OCI ref, digest…" className="w-full sm:w-80" />}
        right={isAdmin ? <Btn variant="primary" size="md" onClick={() => { setPullError(null); setLastPulled(null); setPullOpen(true); }}><Download className="h-3.5 w-3.5" /> Pull OCI Image</Btn> : undefined}
      />

      <Card className="overflow-hidden">
        {loading && images.length === 0 ? (
          <EmptyState description="Loading images…" />
        ) : filtered.length === 0 ? (
          <EmptyState className="p-10" icon={<Layers className="h-7 w-7" />} description='No images found. Click "Pull OCI Image" to pull any Docker / OCI rootfs directly without Docker daemon.' />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pl-4 pr-2 font-medium w-8" />
                  <th className="py-2.5 pr-4 font-medium">Alias</th><th className="py-2.5 pr-4 font-medium">Source / OCI Reference</th>
                  <th className="py-2.5 pr-4 font-medium">Platform</th><th className="py-2.5 pr-4 font-medium">Size / Files</th>
                  <th className="py-2.5 pr-4 font-medium">Content Digest</th><th className="py-2.5 pr-4 font-medium">Created</th>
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
                          <button type="button" onClick={() => setExpanded((p) => ({ ...p, [img.name]: !p[img.name] }))} className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer" aria-label="Toggle image metadata">
                            {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                          </button>
                        </td>
                        <td className="py-2.5 pr-4 font-mono font-semibold">{img.name}</td>
                        <td className="py-2.5 pr-4">
                          <div className="flex items-center gap-1.5">
                            <Badge tone={isOci ? 'sky' : 'slate'} className="!text-[10px] uppercase">{isOci ? 'OCI' : img.source.split(':')[0]}</Badge>
                            <span className="font-mono text-[11px] truncate max-w-xs">{img.oci_reference ?? img.source}</span>
                          </div>
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-500 dark:text-slate-400">{img.oci_platform ?? img.arch}</td>
                        <td className="py-2.5 pr-4 font-mono text-[11px]">{formatBytes(img.total_bytes)} <span className="text-slate-400">({img.file_count} files)</span></td>
                        <td className="py-2.5 pr-4 font-mono text-[11px]">
                          {img.digest ? <span className="inline-flex items-center gap-1">{shortDigest(img.digest, 12)}<CopyButton value={img.digest} /></span> : <span className="text-slate-400">—</span>}
                        </td>
                        <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-500 whitespace-nowrap">{formatRelativeTime(img.created_at)}</td>
                        <td className="py-2.5 pr-4 text-right">
                          {isAdmin ? (
                            <button type="button" onClick={() => { setForceDelete(false); setDeleteTarget(img); }} title={`Delete image ${img.name}`} aria-label={`Delete image ${img.name}`} className="rounded p-1.5 text-slate-400 hover:bg-rose-500/10 hover:text-rose-500 cursor-pointer">
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          ) : <span className="text-slate-400">—</span>}
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-slate-50/70 dark:bg-[#0e1219]">
                          <td colSpan={8} className="px-6 py-3">
                            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                              <div className="space-y-1 font-mono text-[11px]">
                                <div><span className="text-slate-500">OCI Digest:</span> {img.oci_digest ?? '—'}</div>
                                <div><span className="text-slate-500">Default Workdir:</span> {img.oci_workdir ?? '/workspace'}</div>
                                <div><span className="text-slate-500">Full Digest:</span> <span className="break-all">{img.digest ?? '—'}</span></div>
                              </div>
                              <div>
                                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1">Sanitized Default Env ({envEntries.length})</div>
                                {envEntries.length === 0 ? <div className="text-slate-400 text-[11px]">None</div> : (
                                  <div className="flex flex-wrap gap-1.5">
                                    {envEntries.map(([k, v]) => <span key={k} className="rounded border border-hairline bg-white dark:bg-[#12161f] px-1.5 py-0.5 font-mono text-[11px]">{k}={v}</span>)}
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
      </Card>

      <SlideOver open={pullOpen} onClose={closeDrawer} title="Pull OCI / Docker Image" subtitle="Daemonless OCI Registry v2 pull directly into rsandbox rootfs + optional Object Store publication (Admin-only)" widthClass="max-w-xl">
        <form onSubmit={(e) => void handlePull(e)} className="space-y-4 text-xs">
          <div>
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400 mb-1.5">Quick Presets</div>
            <div className="flex flex-wrap gap-1.5">
              {OCI_PRESETS.map((p) => (
                <button key={p.ref} type="button" onClick={() => setForm((f) => ({ ...f, reference: p.ref, alias: p.alias }))} className="rounded-lg border border-hairline px-2.5 py-1 text-[11px] hover:border-emerald-500/40 hover:bg-emerald-500/10 cursor-pointer">
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <Field label="OCI Image Reference" required>
            <Input mono required value={form.reference} onChange={(e) => setF('reference', e.target.value)} placeholder="oci://python:3.12-slim or ghcr.io/org/tool:v1" className="py-2" />
          </Field>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="Cluster Alias (--as)"><Input mono value={form.alias} onChange={(e) => setF('alias', e.target.value)} placeholder="auto-derived if empty" className="py-2" /></Field>
            <Field label="Target Platform">
              <Select mono value={form.platform} onChange={(e) => setF('platform', e.target.value)} className="py-2">
                <option value="">Auto (linux/host_arch)</option><option value="linux/amd64">linux/amd64</option><option value="linux/arm64">linux/arm64</option>
              </Select>
            </Field>
          </div>

          <Collapsible title="Private Registry Credentials (Memory-Only, Never Persisted)" icon={<Lock className="h-3.5 w-3.5 text-amber-500" />} open={showAuth} onToggle={() => setShowAuth((v) => !v)}>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Username"><Input mono autoComplete="off" value={form.username} onChange={(e) => setF('username', e.target.value)} /></Field>
              <Field label="Password / PAT"><Input mono type="password" autoComplete="off" value={form.password} onChange={(e) => setF('password', e.target.value)} /></Field>
            </div>
            <Field label="Or Registry Identity / Bearer Token">
              <Input mono type="password" autoComplete="off" value={form.registryToken} onChange={(e) => setF('registryToken', e.target.value)} placeholder="Optional alternative to username/password" />
            </Field>
          </Collapsible>

          <Collapsible title="Advanced Pull Settings" open={showAdv} onToggle={() => setShowAdv((v) => !v)}>
            <Field label="Max Unpacked Rootfs Size (MiB, hard cap 8192)">
              <Input mono type="number" min={16} max={8192} value={form.maxUnpackedMb} onChange={(e) => setF('maxUnpackedMb', e.target.value)} className="!w-40" />
            </Field>
            <div className="flex flex-col gap-2">
              <CheckBox checked={form.useBlobCache} onChange={(v) => setF('useBlobCache', v)} label="Reuse local OCI layer blob cache" />
              <CheckBox checked={form.force} onChange={(v) => setF('force', v)} label="Overwrite existing alias (--force)" />
              <CheckBox checked={form.insecureHttp} onChange={(v) => setF('insecureHttp', v)} label="Allow plain HTTP registry (--insecure-http)" className="text-amber-600 dark:text-amber-400" />
            </div>
          </Collapsible>

          {(pulling || Object.keys(layers).length > 0 || pullPhase) && !lastPulled && (
            <div className="rounded-xl border border-hairline bg-slate-50/80 dark:bg-[#0e1219] p-3 space-y-2.5">
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <span className="font-medium flex items-center gap-1.5 min-w-0 truncate">
                  {pulling ? <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-500 shrink-0" /> : pullError ? <XCircle className="h-3.5 w-3.5 text-rose-500 shrink-0" /> : <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500 shrink-0" />}
                  <span className="truncate">{pullPhase || 'Pulling…'}</span>
                </span>
                <span className="font-mono text-slate-500 shrink-0">{elapsedSec}s</span>
              </div>
              {layerTotal > 0 && (() => {
                const entries = Array.from({ length: layerTotal }, (_, i) => ({ index: i, digest: layers[i]?.digest ?? '', status: layers[i]?.status ?? 'pending' }));
                const pct = Math.min(100, Math.round((entries.filter((e) => e.status === 'unpacked').length / layerTotal) * 100));
                return (
                  <div className="space-y-2">
                    <ProgressBar pct={Math.max(pct, pulling ? 8 : pct)} />
                    <div className="max-h-36 overflow-y-auto space-y-1 font-mono text-[10px]">
                      {entries.map((entry) => (
                        <div key={entry.index} className="flex items-center justify-between gap-2 rounded bg-white/70 dark:bg-[#12161f] px-2 py-1 border border-hairline">
                          <span className="text-slate-600 dark:text-slate-300 truncate">#{entry.index + 1} {entry.digest ? shortDigest(entry.digest, 14) : '…'}</span>
                          <Badge tone={entry.status === 'unpacked' ? 'emerald' : entry.status === 'cached' || entry.status === 'downloaded' ? 'sky' : entry.status === 'downloading' || entry.status === 'unpacking' ? 'amber' : 'slate'} className="!text-[10px] uppercase">
                            {entry.status}
                          </Badge>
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
              <div className="flex items-center gap-1.5 font-semibold"><AlertTriangle className="h-4 w-4 shrink-0" /><span>{pullError.code}</span></div>
              <div className="break-words">{pullError.message}</div>
              {pullError.hint && <div className="text-[11px] opacity-90 pt-1">{pullError.hint}</div>}
            </div>
          )}

          {lastPulled && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-emerald-700 dark:text-emerald-300 space-y-1">
              <div className="flex items-center gap-1.5 font-semibold"><CheckCircle2 className="h-4 w-4" /><span>Published {lastPulled.name}</span></div>
              <div className="font-mono text-[11px]">{formatBytes(lastPulled.total_bytes)} · {lastPulled.file_count} files · digest {shortDigest(lastPulled.digest, 16)}</div>
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-hairline">
            <Btn disabled={pulling} onClick={closeDrawer}>Close</Btn>
            <Btn type="submit" variant="primary" size="md" disabled={pulling || !form.reference.trim()}>
              {pulling ? <><Loader2 className="h-3.5 w-3.5 animate-spin" /> Pulling layers… ({elapsedSec}s)</> : <><Download className="h-3.5 w-3.5" /> Pull &amp; Publish</>}
            </Btn>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!deleteTarget} onClose={() => setDeleteTarget(null)} onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete image "${deleteTarget?.name ?? ''}"?`}
        description="Removes the rootfs image from local worker storage and cluster Object Storage. Profiles referencing this image block deletion unless Force is enabled."
        confirmLabel="Delete Image" danger busy={deleting}
        extra={<CheckBox checked={forceDelete} onChange={setForceDelete} label="Force delete even if referenced by profiles (?force=true)" className="text-slate-600 dark:text-slate-300" />}
      />
    </div>
  );
}
