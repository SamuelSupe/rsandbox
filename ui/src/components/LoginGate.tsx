import React, { useState } from 'react';
import {
  ShieldCheck, KeyRound, Eye, EyeOff, AlertTriangle, RefreshCw, LogIn, ChevronDown, ChevronUp, Globe,
} from 'lucide-react';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { ApiError } from '../api/client';
import { Btn, CheckBox } from './ui';

export function LoginGate() {
  const { bootstrap, signIn, signInWithOidc, error: bootError, authCallbackErrorKey, clearAuthCallbackError, retryBootstrap } = useAuth();
  const { lang, toggleLang, t } = useI18n();
  const [token, setToken] = useState('');
  const [show, setShow] = useState(false);
  const [persistSession, setPersistSession] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [redirectingOidc, setRedirectingOidc] = useState(false);
  const [tokenFallbackOpen, setTokenFallbackOpen] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  const oidcEnabled = Boolean(bootstrap?.oidc?.enabled);
  const providerName = bootstrap?.oidc?.display_name || 'OIDC';
  const showTokenForm = !oidcEnabled || (Boolean(bootstrap?.token_login_enabled) && tokenFallbackOpen);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true); setErrMsg(null); clearAuthCallbackError();
    try {
      await signIn(token, persistSession);
      setToken('');
    } catch (err) {
      setErrMsg(err instanceof ApiError && err.status === 401
        ? 'Invalid API token (401 Unauthorized). Check --api-token / RSANDBOXD_API_TOKEN.'
        : err instanceof Error ? err.message : 'Authentication failed');
    } finally { setSubmitting(false); }
  };

  const handleOidcClick = () => {
    setErrMsg(null);
    clearAuthCallbackError();
    setRedirectingOidc(true);
    signInWithOidc();
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4 bg-[#f8fafc] dark:bg-[#0b0d12]">
      <div className="surface-card w-full max-w-md rounded-2xl p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-500">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-semibold tracking-tight">rsandboxd Control Plane</h1>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {bootstrap ? `v${bootstrap.version} · ${bootstrap.ha_mode === 'postgres_active_active' ? 'PG Active-Active HA' : 'Local Mode'}` : 'Connecting to controller…'}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={toggleLang}
            title={lang === 'en' ? '切换为中文' : 'Switch to English'}
            aria-label={lang === 'en' ? 'Switch language to Chinese' : 'Switch language to English'}
            className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer shrink-0"
          >
            <Globe className="h-3.5 w-3.5" />
            <span>{lang === 'en' ? 'EN' : '中文'}</span>
          </button>
        </div>

        {bootError ? (
          <div className="mt-5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-600 dark:text-rose-300 space-y-2">
            <div className="flex items-center gap-2 font-medium"><AlertTriangle className="h-4 w-4 shrink-0" /> Controller unreachable</div>
            <p className="opacity-90">{bootError}</p>
            <Btn variant="danger" onClick={() => void retryBootstrap()}><RefreshCw className="h-3.5 w-3.5" /> Retry Connection</Btn>
          </div>
        ) : (
          <div className="mt-6 space-y-4">
            {authCallbackErrorKey && (
              <div role="alert" className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2">
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>{t(authCallbackErrorKey)}</span>
              </div>
            )}

            {oidcEnabled && (
              <div className="space-y-3">
                <Btn
                  type="button"
                  variant="primary"
                  size="md"
                  disabled={redirectingOidc}
                  onClick={handleOidcClick}
                  className="w-full py-2.5 text-sm font-semibold"
                >
                  <LogIn className="h-4 w-4" />
                  {redirectingOidc
                    ? t('login.redirectingOidc', { provider: providerName })
                    : t('login.signInWithOidc', { provider: providerName })}
                </Btn>

                {bootstrap?.token_login_enabled && (
                  <div className="pt-1">
                    <button
                      type="button"
                      onClick={() => setTokenFallbackOpen((v) => !v)}
                      aria-expanded={tokenFallbackOpen}
                      className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-hairline px-3 py-1.5 text-xs text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 cursor-pointer"
                    >
                      <KeyRound className="h-3.5 w-3.5" />
                      <span>{t('login.tokenFallbackToggle')}</span>
                      {tokenFallbackOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                    </button>
                  </div>
                )}
              </div>
            )}

            {showTokenForm && (
              <form onSubmit={(e) => void handleSubmit(e)} className={`space-y-4 ${oidcEnabled ? 'border-t border-hairline pt-4' : ''}`}>
                <div>
                  <label htmlFor="admin-token-input" className="block text-xs font-medium text-slate-600 dark:text-slate-300 mb-1.5">{t('login.tokenLabel')}</label>
                  <div className="relative">
                    <KeyRound className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
                    <input
                      id="admin-token-input" type={show ? 'text' : 'password'} autoComplete="off" autoFocus={!oidcEnabled} value={token}
                      onChange={(e) => setToken(e.target.value)} placeholder={t('login.tokenPlaceholder')}
                      className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] pl-9 pr-10 py-2 text-sm font-mono focus:border-emerald-500 focus:outline-none focus:ring-1 focus:ring-emerald-500"
                    />
                    <button type="button" onClick={() => setShow((v) => !v)} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer" aria-label={show ? 'Hide token' : 'Show token'}>
                      {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>
                <CheckBox checked={persistSession} onChange={setPersistSession} className="text-slate-500 dark:text-slate-400" label={<>Keep token in tab <span className="font-mono">sessionStorage</span> (cleared on tab close)</>} />
                {errMsg && <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-600 dark:text-rose-300">{errMsg}</div>}
                <Btn type="submit" variant={oidcEnabled ? 'secondary' : 'primary'} size="md" disabled={submitting || !token.trim()} className="w-full py-2 text-sm">
                  {submitting ? t('login.verifying') : t('login.verifyEnter')}
                </Btn>
              </form>
            )}

            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
              {oidcEnabled ? t('login.oidcHint') : t('login.tokenHint')}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
