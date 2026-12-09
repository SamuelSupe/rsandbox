import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { ApiError, api, mapOidcErrorKey, sanitizeReturnToPath, setApiToken, setOnUnauthorized } from '../api/client';
import type { AuthUserInfo, ConsoleRole, UiBootstrapResponse } from '../api/types';

const SESSION_KEY = 'rsandboxd_admin_token';

interface AuthContextValue {
  bootstrap: UiBootstrapResponse | null;
  user: AuthUserInfo | null;
  role: ConsoleRole;
  isAdmin: boolean;
  loading: boolean;
  authenticated: boolean;
  error: string | null;
  authCallbackErrorKey: string | null;
  clearAuthCallbackError: () => void;
  signIn: (token: string, persistSession: boolean) => Promise<void>;
  signInWithOidc: () => void;
  signOut: () => Promise<void>;
  retryBootstrap: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);
const readStorage = () => { try { return sessionStorage.getItem(SESSION_KEY); } catch { return null; } };
const writeStorage = (v: string | null) => { try { if (v) sessionStorage.setItem(SESSION_KEY, v); else sessionStorage.removeItem(SESSION_KEY); } catch { /* ignore */ } };

function consumeCallbackErrorFromUrl(): string | null {
  try {
    const url = new URL(window.location.href);
    const code = url.searchParams.get('auth_error');
    if (!code) return null;
    url.searchParams.delete('auth_error');
    const clean = `${url.pathname}${url.search}${url.hash}`;
    window.history.replaceState(window.history.state, '', clean);
    return mapOidcErrorKey(code);
  } catch {
    return null;
  }
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [bootstrap, setBootstrap] = useState<UiBootstrapResponse | null>(null);
  const [user, setUser] = useState<AuthUserInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [authCallbackErrorKey, setAuthCallbackErrorKey] = useState<string | null>(() => consumeCallbackErrorFromUrl());

  const applyAuth = useCallback((u: AuthUserInfo, token: string | null = null) => {
    setApiToken(token);
    setUser(u);
    setAuthenticated(true);
  }, []);

  const clearLocalAuth = useCallback(() => {
    setApiToken(null);
    writeStorage(null);
    setUser(null);
    setAuthenticated(false);
  }, []);

  useEffect(() => {
    setOnUnauthorized(clearLocalAuth);
    return () => setOnUnauthorized(null);
  }, [clearLocalAuth]);

  const init = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      // Fetch bootstrap metadata and active OIDC cookie session concurrently to avoid a second startup RTT.
      const [boot, meRes] = await Promise.all([
        api.bootstrap(),
        api.authMe().catch(() => null),
      ]);
      setBootstrap(boot);
      if (!boot.auth_required) {
        applyAuth({ subject: 'local-dev', name: 'Local Dev', role: 'admin', auth_method: 'none' });
        return;
      }
      if (meRes?.authenticated && meRes.user) {
        applyAuth(meRes.user);
        return;
      }

      if (boot.token_login_enabled) {
        const stored = readStorage();
        if (stored) {
          try {
            const tokenMe = await api.authMe(stored);
            if (tokenMe.authenticated && tokenMe.user) {
              applyAuth(tokenMe.user, stored);
              return;
            }
          } catch {
            // Invalid stored token; scrub it below.
          }
          writeStorage(null);
          setApiToken(null);
        }
      } else {
        writeStorage(null);
        setApiToken(null);
      }

      setUser(null);
      setAuthenticated(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to connect to rsandboxd controller');
      setUser(null);
      setAuthenticated(false);
    } finally {
      setLoading(false);
    }
  }, [applyAuth]);

  useEffect(() => { void init(); }, [init]);

  const signIn = useCallback(async (token: string, persistSession: boolean) => {
    const trimmed = token.trim();
    if (!trimmed) throw new ApiError(400, 'EMPTY_TOKEN', 'API token cannot be empty');
    await api.metrics(trimmed);
    writeStorage(persistSession ? trimmed : null);
    setAuthCallbackErrorKey(null);
    applyAuth({ subject: 'api-token', name: 'Admin API Token', role: 'admin', auth_method: 'api_token' }, trimmed);
  }, [applyAuth]);

  const signInWithOidc = useCallback(() => {
    const loginPath = bootstrap?.oidc?.login_path || '/v1/auth/oidc/login';
    const returnTo = sanitizeReturnToPath(window.location.pathname, window.location.search);
    window.location.assign(`${loginPath}?return_to=${encodeURIComponent(returnTo)}`);
  }, [bootstrap?.oidc?.login_path]);

  const signOut = useCallback(async () => {
    const wasOidc = user?.auth_method === 'oidc';
    let redirectUrl: string | null = null;
    // Clear any server-side OIDC session cookie whenever OIDC is enabled (even if currently using token fallback),
    // preventing a stale OIDC cookie from re-authenticating the user on reload.
    if (bootstrap?.oidc?.enabled || wasOidc) {
      try {
        const res = await api.logout();
        if (wasOidc && res.logout_redirect_url && /^https?:\/\//i.test(res.logout_redirect_url)) {
          redirectUrl = res.logout_redirect_url;
        }
      } catch {
        // Proceed with local sign-out even if server logout call failed.
      }
    }
    clearLocalAuth();
    if (redirectUrl) {
      window.location.assign(redirectUrl);
    }
  }, [bootstrap?.oidc?.enabled, user?.auth_method, clearLocalAuth]);

  const role: ConsoleRole = user?.role ?? (bootstrap && !bootstrap.auth_required ? 'admin' : 'viewer');
  const isAdmin = role === 'admin';

  return (
    <AuthContext.Provider
      value={{
        bootstrap,
        user,
        role,
        isAdmin,
        loading,
        authenticated,
        error,
        authCallbackErrorKey,
        clearAuthCallbackError: () => setAuthCallbackErrorKey(null),
        signIn,
        signInWithOidc,
        signOut,
        retryBootstrap: init,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
