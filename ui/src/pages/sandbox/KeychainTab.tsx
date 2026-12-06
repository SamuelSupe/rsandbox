import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Clock,
  Eye,
  EyeOff,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { api, describeError } from '../../api/client';
import type { KeychainMeta } from '../../api/types';
import { useToast } from '../../state/toast';
import { ConfirmModal, SlideOver } from '../../components/SlideOver';
import { CopyButton } from '../../components/CopyButton';
import { formatTimestamp } from '../../utils/format';

interface RevealedSecret {
  value: string;
  expiresAtMs: number;
}

const REVEAL_TTL_MS = 30_000;

export function KeychainTab({ sandboxId }: { sandboxId: string }) {
  const { pushError, pushSuccess } = useToast();

  const [keys, setKeys] = useState<KeychainMeta[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  // Plaintext secrets live strictly in ephemeral React state and auto-clear after 30s or unmount
  const [revealed, setRevealed] = useState<Record<string, RevealedSecret>>({});
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const [setOpen, setSetOpen] = useState(false);
  const [keyInput, setKeyInput] = useState('');
  const [valueInput, setValueInput] = useState('');
  const [saving, setSaving] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);

  const hasRevealed = Object.keys(revealed).length > 0;

  // 1s ticker to update live auto-mask countdown badges and purge expired secrets
  useEffect(() => {
    if (!hasRevealed) return;
    const id = window.setInterval(() => {
      const now = Date.now();
      setNowMs(now);
      setRevealed((prev) => {
        let changed = false;
        const next: Record<string, RevealedSecret> = {};
        for (const [k, entry] of Object.entries(prev)) {
          if (entry.expiresAtMs > now) {
            next[k] = entry;
          } else {
            changed = true;
          }
        }
        return changed ? next : prev;
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [hasRevealed]);

  const load = async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const res = await api.keychainList(sandboxId);
      setKeys(res.keys ?? []);
    } catch (err) {
      setLoadError(describeError(err));
      pushError('Failed to load keychain keys', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setRevealed({});
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sandboxId]);

  const toggleReveal = async (key: string) => {
    if (revealed[key] !== undefined) {
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
      return;
    }
    setBusyKey(key);
    try {
      const entry = await api.keychainGet(sandboxId, key);
      const now = Date.now();
      setNowMs(now);
      setRevealed((prev) => ({
        ...prev,
        [key]: { value: entry.value, expiresAtMs: now + REVEAL_TTL_MS },
      }));
    } catch (err) {
      pushError('Failed to reveal secret', err);
    } finally {
      setBusyKey(null);
    }
  };

  const handleSet = async (e: React.FormEvent) => {
    e.preventDefault();
    const k = keyInput.trim();
    if (!k) return;
    setSaving(true);
    try {
      await api.keychainSet(sandboxId, k, valueInput);
      setValueInput('');
      setKeyInput('');
      setSetOpen(false);
      pushSuccess('Secret stored in encrypted keychain', k);
      await load();
    } catch (err) {
      pushError('Failed to store secret', err);
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (key: string) => {
    setDeleting(true);
    try {
      await api.keychainDelete(sandboxId, key);
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
      setDeleteTarget(null);
      pushSuccess('Secret deleted', key);
      await load();
    } catch (err) {
      pushError('Delete secret failed', err);
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Admin-only Security Boundary Banner */}
      <div className="rounded-xl border border-indigo-500/30 bg-indigo-500/10 px-4 py-3 text-xs text-indigo-800 dark:text-indigo-200 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <ShieldCheck className="h-4 w-4 text-indigo-500 shrink-0 mt-0.5" />
          <div className="min-w-0">
            <div className="font-semibold">
              Admin-Only Encrypted Keychain Vault · Strictly Isolated from /mcp
            </div>
            <div className="mt-0.5 opacity-90">
              Values are encrypted at rest with per-sandbox AES-256-GCM subkeys, never exposed on
              MCP endpoints, never written to browser storage, and auto-masked 30 seconds after
              reveal.
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1 rounded-lg border border-indigo-500/30 px-2.5 py-1.5 text-xs hover:bg-indigo-500/15 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => {
              setKeyInput('');
              setValueInput('');
              setSetOpen(true);
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer"
          >
            <Plus className="h-3.5 w-3.5" />
            Add / Rotate Secret
          </button>
        </div>
      </div>

      {loadError && (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-700 dark:text-rose-300 flex flex-wrap items-center justify-between gap-3"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>{loadError}</span>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            className="rounded-lg bg-rose-600 px-3 py-1 font-medium text-white hover:bg-rose-500 cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}

      {/* Keys Table */}
      <div className="surface-card rounded-xl overflow-hidden">
        {loading && keys.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">Loading keychain keys…</div>
        ) : keys.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-600 dark:text-slate-400 space-y-2">
            <KeyRound className="mx-auto h-7 w-7 text-slate-400" />
            <div>No secrets stored in this sandbox keychain yet.</div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-hairline bg-slate-50/70 dark:bg-[#0e1219] text-[11px] text-slate-600 dark:text-slate-400">
                  <th className="py-2.5 pl-4 pr-3 font-medium">Key</th>
                  <th className="py-2.5 pr-3 font-medium">Value</th>
                  <th className="py-2.5 pr-3 font-medium">Updated</th>
                  <th className="py-2.5 pr-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/70">
                {keys.map((item) => {
                  const secret = revealed[item.key];
                  const secsLeft = secret
                    ? Math.max(1, Math.ceil((secret.expiresAtMs - nowMs) / 1000))
                    : 0;
                  return (
                    <tr key={item.key} className="hover:bg-slate-50 dark:hover:bg-slate-800/30">
                      <td className="py-2.5 pl-4 pr-3 font-mono font-semibold">{item.key}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px]">
                        {secret !== undefined ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <div className="inline-flex items-center gap-1.5 rounded bg-amber-500/12 border border-amber-500/30 px-2 py-0.5 max-w-md">
                              <span className="truncate">{secret.value}</span>
                              <CopyButton value={secret.value} />
                            </div>
                            <span className="inline-flex items-center gap-1 text-[10px] text-amber-700 dark:text-amber-300">
                              <Clock className="h-3 w-3" />
                              hides in {secsLeft}s
                            </span>
                          </div>
                        ) : (
                          <span className="text-slate-400 tracking-widest">••••••••••••</span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {formatTimestamp(item.updated_at)}
                      </td>
                      <td className="py-2.5 pr-4">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={busyKey === item.key}
                            onClick={() => void toggleReveal(item.key)}
                            className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                          >
                            {secret !== undefined ? (
                              <>
                                <EyeOff className="h-3 w-3" /> Hide
                              </>
                            ) : (
                              <>
                                <Eye className="h-3 w-3" /> Reveal
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setKeyInput(item.key);
                              setValueInput('');
                              setSetOpen(true);
                            }}
                            className="rounded-lg border border-hairline px-2 py-1 text-[11px] hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                          >
                            Rotate
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(item.key)}
                            className="rounded-lg border border-hairline p-1 text-slate-400 hover:text-rose-500 hover:border-rose-500/30 cursor-pointer"
                            title="Delete secret"
                            aria-label={`Delete secret ${item.key}`}
                          >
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
      </div>

      {/* Add / Rotate Secret Drawer */}
      <SlideOver
        open={setOpen}
        onClose={() => {
          setValueInput('');
          setSetOpen(false);
        }}
        title="Store / Rotate Keychain Secret"
        subtitle="Encrypted in-sandbox using per-sandbox KEK-wrapped subkeys"
        widthClass="max-w-lg"
      >
        <form onSubmit={(e) => void handleSet(e)} className="space-y-4 text-xs">
          <div>
            <label htmlFor="kc-key-name" className="block font-medium mb-1">
              Secret Key Name <span className="text-rose-500">*</span>
            </label>
            <input
              id="kc-key-name"
              type="text"
              required
              autoComplete="off"
              value={keyInput}
              onChange={(e) => setKeyInput(e.target.value)}
              placeholder="e.g. github/token or OPENAI_API_KEY"
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-3 py-2 font-mono"
            />
          </div>
          <div>
            <label htmlFor="kc-key-val" className="block font-medium mb-1">
              Secret Value <span className="text-rose-500">*</span>
            </label>
            <textarea
              id="kc-key-val"
              rows={4}
              required
              autoComplete="off"
              value={valueInput}
              onChange={(e) => setValueInput(e.target.value)}
              placeholder="Paste secret material (never logged or saved in browser storage)"
              className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] p-2.5 font-mono"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2 border-t border-hairline">
            <button
              type="button"
              onClick={() => {
                setValueInput('');
                setSetOpen(false);
              }}
              className="rounded-lg border border-hairline px-3 py-1.5 font-medium cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving || !keyInput.trim()}
              className="rounded-lg bg-emerald-600 px-4 py-1.5 font-medium text-white hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
            >
              {saving ? 'Encrypting…' : 'Save Secret'}
            </button>
          </div>
        </form>
      </SlideOver>

      <ConfirmModal
        open={!!deleteTarget}
        onClose={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && void handleDelete(deleteTarget)}
        title={`Delete secret "${deleteTarget ?? ''}"?`}
        description="This permanently removes the encrypted secret entry from this sandbox keychain."
        confirmLabel="Delete Secret"
        danger
        busy={deleting}
      />
    </div>
  );
}
