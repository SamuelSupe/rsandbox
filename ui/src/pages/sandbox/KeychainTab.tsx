import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Clock, Eye, EyeOff, KeyRound, Lock, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { api, describeError, isAbortError } from '../../api/client';
import type { KeychainMeta, KeychainValueSource } from '../../api/types';
import { useToast } from '../../state/toast';
import { ConfirmModal, SlideOver } from '../../components/SlideOver';
import { CopyButton } from '../../components/CopyButton';
import { Btn, Card, EmptyState, ErrorBanner, Field, Input, Textarea } from '../../components/ui';
import { formatTimestamp } from '../../utils/format';

const REVEAL_TTL_MS = 30_000;

export function KeychainTab({ sandboxId }: { sandboxId: string }) {
  const { pushError, pushSuccess } = useToast();
  const [keys, setKeys] = useState<KeychainMeta[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [revealed, setRevealed] = useState<Record<string, { value: string; vaultRef?: string | null; expiresAtMs: number }>>({});
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [setOpen, setSetOpen] = useState(false);
  const [keyInput, setKeyInput] = useState('');
  const [sourceMode, setSourceMode] = useState<KeychainValueSource>('literal');
  const [valueInput, setValueInput] = useState('');
  const [vaultRefInput, setVaultRefInput] = useState('');
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const aborts = useRef<{ list?: AbortController; reveal?: AbortController; rotate?: AbortController }>({});
  const sbxGenRef = useRef(0);

  const hasRevealed = Object.keys(revealed).length > 0;
  useEffect(() => {
    if (!hasRevealed) return;
    const id = window.setInterval(() => {
      const now = Date.now();
      setNowMs(now);
      setRevealed((prev) => {
        const entries = Object.entries(prev).filter(([, e]) => e.expiresAtMs > now);
        return entries.length === Object.keys(prev).length ? prev : Object.fromEntries(entries);
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [hasRevealed]);

  const load = useCallback(async () => {
    aborts.current.list?.abort();
    const ac = (aborts.current.list = new AbortController());
    const gen = sbxGenRef.current;
    setLoading(true); setLoadError(null);
    try {
      const res = await api.keychainList(sandboxId, undefined, ac.signal);
      if (ac.signal.aborted || gen !== sbxGenRef.current) return;
      setKeys(res.keys ?? []);
    } catch (err) {
      if (ac.signal.aborted || isAbortError(err) || gen !== sbxGenRef.current) return;
      setLoadError(describeError(err)); pushError('Failed to load keychain keys', err);
    } finally {
      if (!ac.signal.aborted && gen === sbxGenRef.current) setLoading(false);
    }
  }, [sandboxId, pushError]);

  useEffect(() => {
    sbxGenRef.current += 1;
    Object.values(aborts.current).forEach((c) => c?.abort());
    aborts.current = {};
    setKeys([]); setRevealed({}); setLoadError(null); setBusyKey(null);
    setSetOpen(false); setKeyInput(''); setValueInput(''); setVaultRefInput(''); setSourceMode('literal');
    setDeleteTarget(null);
    void load();
    return () => {
      sbxGenRef.current += 1;
      Object.values(aborts.current).forEach((c) => c?.abort());
    };
  }, [sandboxId, load]);

  const toggleReveal = async (key: string) => {
    if (revealed[key] !== undefined) {
      setRevealed((prev) => { const n = { ...prev }; delete n[key]; return n; });
      return;
    }
    aborts.current.reveal?.abort();
    const ac = (aborts.current.reveal = new AbortController());
    const gen = sbxGenRef.current;
    setBusyKey(key);
    try {
      const entry = await api.keychainGet(sandboxId, key, undefined, false, ac.signal);
      if (ac.signal.aborted || gen !== sbxGenRef.current) return;
      const now = Date.now();
      setNowMs(now);
      setRevealed((prev) => ({ ...prev, [key]: { value: entry.value, vaultRef: entry.vault_ref, expiresAtMs: now + REVEAL_TTL_MS } }));
    } catch (err) {
      if (!ac.signal.aborted && !isAbortError(err) && gen === sbxGenRef.current) pushError('Failed to reveal secret', err);
    } finally {
      if (gen === sbxGenRef.current) setBusyKey((cur) => (cur === key ? null : cur));
    }
  };

  const openRotate = async (item: KeychainMeta) => {
    aborts.current.rotate?.abort();
    setKeyInput(item.key);
    setValueInput('');
    setVaultRefInput('');
    const mode: KeychainValueSource = item.source === 'vault' ? 'vault' : 'literal';
    setSourceMode(mode);
    setSetOpen(true);
    if (mode === 'vault') {
      const ac = (aborts.current.rotate = new AbortController());
      const gen = sbxGenRef.current;
      try {
        const metaEntry = await api.keychainGet(sandboxId, item.key, undefined, true, ac.signal);
        if (ac.signal.aborted || gen !== sbxGenRef.current) return;
        if (metaEntry.vault_ref) setVaultRefInput(metaEntry.vault_ref);
      } catch { /* non-fatal: user can enter new vault_ref manually */ }
    }
  };

  const handleSet = async (e: React.FormEvent) => {
    e.preventDefault();
    const k = keyInput.trim();
    if (!k) return;
    if (sourceMode === 'vault' && !vaultRefInput.trim()) return;
    const gen = sbxGenRef.current;
    setSaving(true);
    try {
      const payload = sourceMode === 'vault' ? { vault_ref: vaultRefInput.trim() } : { value: valueInput };
      await api.keychainSet(sandboxId, k, payload);
      if (gen !== sbxGenRef.current) return;
      const normKey = k.replace(/^\/+/, '');
      setRevealed((prev) => {
        if (prev[k] === undefined && prev[normKey] === undefined) return prev;
        const next = { ...prev };
        delete next[k];
        delete next[normKey];
        return next;
      });
      setValueInput(''); setVaultRefInput(''); setKeyInput(''); setSetOpen(false);
      pushSuccess(sourceMode === 'vault' ? 'Vault reference stored in encrypted keychain' : 'Secret stored in encrypted keychain', k);
      await load();
    } catch (err) {
      if (gen === sbxGenRef.current) pushError('Failed to store secret', err);
    } finally {
      if (gen === sbxGenRef.current) setSaving(false);
    }
  };

  const handleDelete = async (key: string) => {
    const gen = sbxGenRef.current;
    setDeleting(true);
    try {
      await api.keychainDelete(sandboxId, key);
      if (gen !== sbxGenRef.current) return;
      setRevealed((prev) => { const n = { ...prev }; delete n[key]; return n; });
      setDeleteTarget(null);
      pushSuccess('Secret deleted', key);
      await load();
    } catch (err) {
      if (gen === sbxGenRef.current) pushError('Delete secret failed', err);
    } finally {
      if (gen === sbxGenRef.current) setDeleting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-indigo-500/30 bg-indigo-500/10 px-4 py-3 text-xs text-indigo-800 dark:text-indigo-200 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <ShieldCheck className="h-4 w-4 text-indigo-500 shrink-0 mt-0.5" />
          <div className="min-w-0">
            <div className="font-semibold">Admin-Only Encrypted Keychain Vault · Strictly Isolated from /mcp</div>
            <div className="mt-0.5 opacity-90">Values are encrypted at rest with per-sandbox AES-256-GCM subkeys, never exposed on MCP endpoints, never written to browser storage, and auto-masked 30 seconds after reveal.</div>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <Btn onClick={() => void load()} className="border-indigo-500/30 hover:bg-indigo-500/15"><RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} /> Refresh</Btn>
          <Btn variant="primary" onClick={() => { setKeyInput(''); setSourceMode('literal'); setValueInput(''); setVaultRefInput(''); setSetOpen(true); }}><Plus className="h-3.5 w-3.5" /> Add / Rotate Secret</Btn>
        </div>
      </div>

      {loadError && <ErrorBanner message={loadError} onRetry={() => void load()} />}

      <Card className="overflow-hidden">
        {loading && keys.length === 0 ? (
          <EmptyState description="Loading keychain keys…" />
        ) : keys.length === 0 ? (
          <EmptyState className="p-10" icon={<KeyRound className="h-7 w-7" />} description="No secrets stored in this sandbox keychain yet." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-600 dark:text-slate-400">
                  <th className="py-2.5 pl-4 pr-3 font-medium">Key</th><th className="py-2.5 pr-3 font-medium">Value</th>
                  <th className="py-2.5 pr-3 font-medium">Updated</th><th className="py-2.5 pr-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                {keys.map((item) => {
                  const secret = revealed[item.key];
                  const secsLeft = secret ? Math.max(1, Math.ceil((secret.expiresAtMs - nowMs) / 1000)) : 0;
                  return (
                    <tr key={item.key} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                      <td className="py-2.5 pl-4 pr-3 font-mono font-semibold">
                        <div className="flex items-center gap-2">
                          <span>{item.key}</span>
                          {item.source === 'vault' ? (
                            <span className="inline-flex items-center gap-1 rounded-full border border-violet-500/30 bg-violet-500/12 px-2 py-0.5 font-sans text-[10px] font-medium text-violet-700 dark:text-violet-300">
                              <Lock className="h-2.5 w-2.5" /> Vault
                            </span>
                          ) : (
                            <span className="inline-flex items-center rounded-full border border-slate-300/60 dark:border-slate-700 bg-slate-100/70 dark:bg-slate-800/60 px-2 py-0.5 font-sans text-[10px] font-medium text-slate-600 dark:text-slate-400">
                              Local
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px]">
                        {secret ? (
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <div className="inline-flex items-center gap-1.5 rounded bg-amber-500/12 border border-amber-500/30 px-2 py-0.5 max-w-md">
                                <span className="truncate">{secret.value}</span><CopyButton value={secret.value} />
                              </div>
                              <span className="inline-flex items-center gap-1 text-[10px] text-amber-700 dark:text-amber-300"><Clock className="h-3 w-3" /> hides in {secsLeft}s</span>
                            </div>
                            {secret.vaultRef && (
                              <div className="text-[10px] text-violet-700 dark:text-violet-300 truncate max-w-md" title={secret.vaultRef}>
                                ref: {secret.vaultRef}
                              </div>
                            )}
                          </div>
                        ) : <span className="text-slate-400 tracking-widest">••••••••••••</span>}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">{formatTimestamp(item.updated_at)}</td>
                      <td className="py-2.5 pr-4">
                        <div className="flex items-center justify-end gap-1.5">
                          <Btn size="xs" disabled={busyKey === item.key} onClick={() => void toggleReveal(item.key)}>
                            {secret ? <><EyeOff className="h-3 w-3" /> Hide</> : <><Eye className="h-3 w-3" /> Reveal</>}
                          </Btn>
                          <Btn size="xs" onClick={() => void openRotate(item)}>Rotate</Btn>
                          <button type="button" onClick={() => setDeleteTarget(item.key)} className="rounded-lg border border-hairline p-1 text-slate-400 hover:text-rose-500 hover:border-rose-500/30 cursor-pointer" title="Delete secret" aria-label={`Delete secret ${item.key}`}>
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <SlideOver open={setOpen} onClose={() => { setValueInput(''); setVaultRefInput(''); setSetOpen(false); }} title="Store / Rotate Keychain Secret" subtitle="Encrypted in-sandbox using per-sandbox KEK-wrapped subkeys" widthClass="max-w-lg">
        <form onSubmit={(e) => void handleSet(e)} className="space-y-4 text-xs">
          <Field label="Secret Key Name" required htmlFor="kc-key-name"><Input id="kc-key-name" mono required autoComplete="off" value={keyInput} onChange={(e) => setKeyInput(e.target.value)} placeholder="e.g. github/token or OPENAI_API_KEY" className="py-2" /></Field>
          <Field label="Secret Source">
            <div className="inline-flex rounded-lg border border-hairline p-0.5 bg-slate-100/70 dark:bg-slate-900/70">
              <button
                type="button"
                onClick={() => setSourceMode('literal')}
                className={`px-3 py-1 rounded-md text-xs font-medium cursor-pointer transition ${sourceMode === 'literal' ? 'bg-white dark:bg-slate-800 shadow-sm text-slate-900 dark:text-slate-100' : 'text-slate-600 dark:text-slate-400'}`}
              >
                Local Secret
              </button>
              <button
                type="button"
                onClick={() => setSourceMode('vault')}
                className={`inline-flex items-center gap-1 px-3 py-1 rounded-md text-xs font-medium cursor-pointer transition ${sourceMode === 'vault' ? 'bg-violet-600 text-white shadow-sm' : 'text-slate-600 dark:text-slate-400'}`}
              >
                <Lock className="h-3 w-3" /> Vault Reference
              </button>
            </div>
          </Field>
          {sourceMode === 'literal' ? (
            <Field label="Secret Value" required htmlFor="kc-key-val"><Textarea id="kc-key-val" mono rows={4} required autoComplete="off" value={valueInput} onChange={(e) => setValueInput(e.target.value)} placeholder="Paste secret material (never logged or saved in browser storage)" className="p-2.5" /></Field>
          ) : (
            <Field label="Vault Reference URI" required htmlFor="kc-vault-ref" hint="Only the encrypted URI is stored in sandbox SQLite. Controller resolves it on demand from Vault (subject to allowed Vault prefixes).">
              <Input id="kc-vault-ref" mono required autoComplete="off" value={vaultRefInput} onChange={(e) => setVaultRefInput(e.target.value)} placeholder="vault://secret/sandbox/app#api_key" className="py-2" />
            </Field>
          )}
          <div className="flex justify-end gap-2 pt-2 border-t border-hairline">
            <Btn onClick={() => { setValueInput(''); setVaultRefInput(''); setSetOpen(false); }}>Cancel</Btn>
            <Btn type="submit" variant="primary" size="md" disabled={saving || !keyInput.trim() || (sourceMode === 'vault' && !vaultRefInput.trim())}>
              {saving ? 'Encrypting…' : sourceMode === 'vault' ? 'Save Vault Reference' : 'Save Secret'}
            </Btn>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!deleteTarget} onClose={() => setDeleteTarget(null)} onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete secret "${deleteTarget ?? ''}"?`}
        description="This permanently removes the encrypted secret entry from this sandbox keychain."
        confirmLabel="Delete Secret" danger busy={deleting}
      />
    </div>
  );
}
