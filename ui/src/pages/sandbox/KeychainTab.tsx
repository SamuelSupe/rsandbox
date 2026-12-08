import React, { useEffect, useState } from 'react';
import { Clock, Eye, EyeOff, KeyRound, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { api, describeError } from '../../api/client';
import type { KeychainMeta } from '../../api/types';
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
  const [revealed, setRevealed] = useState<Record<string, { value: string; expiresAtMs: number }>>({});
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [setOpen, setSetOpen] = useState(false);
  const [keyInput, setKeyInput] = useState('');
  const [valueInput, setValueInput] = useState('');
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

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

  const load = async () => {
    setLoading(true); setLoadError(null);
    try { setKeys((await api.keychainList(sandboxId)).keys ?? []); }
    catch (err) { setLoadError(describeError(err)); pushError('Failed to load keychain keys', err); }
    finally { setLoading(false); }
  };

  useEffect(() => { setRevealed({}); void load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [sandboxId]);

  const toggleReveal = async (key: string) => {
    if (revealed[key] !== undefined) {
      setRevealed((prev) => { const n = { ...prev }; delete n[key]; return n; });
      return;
    }
    setBusyKey(key);
    try {
      const entry = await api.keychainGet(sandboxId, key);
      const now = Date.now();
      setNowMs(now);
      setRevealed((prev) => ({ ...prev, [key]: { value: entry.value, expiresAtMs: now + REVEAL_TTL_MS } }));
    } catch (err) { pushError('Failed to reveal secret', err); }
    finally { setBusyKey(null); }
  };

  const handleSet = async (e: React.FormEvent) => {
    e.preventDefault();
    const k = keyInput.trim();
    if (!k) return;
    setSaving(true);
    try {
      await api.keychainSet(sandboxId, k, valueInput);
      setValueInput(''); setKeyInput(''); setSetOpen(false);
      pushSuccess('Secret stored in encrypted keychain', k);
      await load();
    } catch (err) { pushError('Failed to store secret', err); }
    finally { setSaving(false); }
  };

  const handleDelete = async (key: string) => {
    setDeleting(true);
    try {
      await api.keychainDelete(sandboxId, key);
      setRevealed((prev) => { const n = { ...prev }; delete n[key]; return n; });
      setDeleteTarget(null);
      pushSuccess('Secret deleted', key);
      await load();
    } catch (err) { pushError('Delete secret failed', err); }
    finally { setDeleting(false); }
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
          <Btn variant="primary" onClick={() => { setKeyInput(''); setValueInput(''); setSetOpen(true); }}><Plus className="h-3.5 w-3.5" /> Add / Rotate Secret</Btn>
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
                      <td className="py-2.5 pl-4 pr-3 font-mono font-semibold">{item.key}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px]">
                        {secret ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <div className="inline-flex items-center gap-1.5 rounded bg-amber-500/12 border border-amber-500/30 px-2 py-0.5 max-w-md">
                              <span className="truncate">{secret.value}</span><CopyButton value={secret.value} />
                            </div>
                            <span className="inline-flex items-center gap-1 text-[10px] text-amber-700 dark:text-amber-300"><Clock className="h-3 w-3" /> hides in {secsLeft}s</span>
                          </div>
                        ) : <span className="text-slate-400 tracking-widest">••••••••••••</span>}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">{formatTimestamp(item.updated_at)}</td>
                      <td className="py-2.5 pr-4">
                        <div className="flex items-center justify-end gap-1.5">
                          <Btn size="xs" disabled={busyKey === item.key} onClick={() => void toggleReveal(item.key)}>
                            {secret ? <><EyeOff className="h-3 w-3" /> Hide</> : <><Eye className="h-3 w-3" /> Reveal</>}
                          </Btn>
                          <Btn size="xs" onClick={() => { setKeyInput(item.key); setValueInput(''); setSetOpen(true); }}>Rotate</Btn>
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

      <SlideOver open={setOpen} onClose={() => { setValueInput(''); setSetOpen(false); }} title="Store / Rotate Keychain Secret" subtitle="Encrypted in-sandbox using per-sandbox KEK-wrapped subkeys" widthClass="max-w-lg">
        <form onSubmit={(e) => void handleSet(e)} className="space-y-4 text-xs">
          <Field label="Secret Key Name" required htmlFor="kc-key-name"><Input id="kc-key-name" mono required autoComplete="off" value={keyInput} onChange={(e) => setKeyInput(e.target.value)} placeholder="e.g. github/token or OPENAI_API_KEY" className="py-2" /></Field>
          <Field label="Secret Value" required htmlFor="kc-key-val"><Textarea id="kc-key-val" mono rows={4} required autoComplete="off" value={valueInput} onChange={(e) => setValueInput(e.target.value)} placeholder="Paste secret material (never logged or saved in browser storage)" className="p-2.5" /></Field>
          <div className="flex justify-end gap-2 pt-2 border-t border-hairline">
            <Btn onClick={() => { setValueInput(''); setSetOpen(false); }}>Cancel</Btn>
            <Btn type="submit" variant="primary" size="md" disabled={saving || !keyInput.trim()}>{saving ? 'Encrypting…' : 'Save Secret'}</Btn>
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
