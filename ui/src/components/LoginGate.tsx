import React, { useState } from 'react';
import { ShieldCheck, KeyRound, Eye, EyeOff, AlertTriangle, RefreshCw } from 'lucide-react';
import { useAuth } from '../state/auth';
import { ApiError } from '../api/client';

export function LoginGate() {
  const { bootstrap, signIn, error: bootError, retryBootstrap } = useAuth();
  const [token, setToken] = useState('');
  const [show, setShow] = useState(false);
  const [persistSession, setPersistSession] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setErrMsg(null);
    try {
      await signIn(token, persistSession);
      setToken('');
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setErrMsg('Invalid API token (401 Unauthorized). Check --api-token / RSANDBOXD_API_TOKEN.');
      } else {
        setErrMsg(err instanceof Error ? err.message : 'Authentication failed');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4 bg-[#f8fafc] dark:bg-[#0b0d12]">
      <div className="surface-card w-full max-w-md rounded-2xl p-6 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-500">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight">rsandboxd Control Plane</h1>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {bootstrap
                ? `v${bootstrap.version} · ${bootstrap.ha_mode === 'postgres_active_active' ? 'PG Active-Active HA' : 'Local Mode'}`
                : 'Connecting to controller…'}
            </p>
          </div>
        </div>

        {bootError ? (
          <div className="mt-5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-600 dark:text-rose-300">
            <div className="flex items-center gap-2 font-medium">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              Controller unreachable
            </div>
            <p className="mt-1 opacity-90">{bootError}</p>
            <button
              type="button"
              onClick={() => void retryBootstrap()}
              className="mt-3 inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-500 cursor-pointer"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Retry Connection
            </button>
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="mt-6 space-y-4">
            <div>
              <label
                htmlFor="admin-token-input"
                className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5"
              >
                Admin API Bearer Token
              </label>
              <div className="relative">
                <KeyRound className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                <input
                  id="admin-token-input"
                  type={show ? 'text' : 'password'}
                  autoComplete="off"
                  autoFocus
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Enter RSANDBOXD_API_TOKEN"
                  className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] pl-9 pr-10 py-2 text-sm font-mono focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
                />
                <button
                  type="button"
                  onClick={() => setShow((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                  aria-label={show ? 'Hide token' : 'Show token'}
                >
                  {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 select-none cursor-pointer">
              <input
                type="checkbox"
                checked={persistSession}
                onChange={(e) => setPersistSession(e.target.checked)}
                className="rounded border-slate-400 text-emerald-600 focus:ring-emerald-500"
              />
              Keep token in tab <span className="font-mono">sessionStorage</span> (cleared on tab
              close)
            </label>

            {errMsg && (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300">
                {errMsg}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting || token.trim().length === 0}
              className="w-full rounded-lg bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer"
            >
              {submitting ? 'Verifying token…' : 'Verify & Enter Console'}
            </button>

            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
              Stateless Bearer auth — compatible with Active-Active PG HA replicas without sticky
              sessions and immune to cross-site CSRF.
            </p>
          </form>
        )}
      </div>
    </div>
  );
}
