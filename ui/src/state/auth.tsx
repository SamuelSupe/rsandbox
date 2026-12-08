import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { ApiError, api, setApiToken, setOnUnauthorized } from '../api/client';
import type { UiBootstrapResponse } from '../api/types';

const SESSION_KEY = 'rsandboxd_admin_token';

interface AuthContextValue {
  bootstrap: UiBootstrapResponse | null; loading: boolean; authenticated: boolean; error: string | null;
  signIn: (token: string, persistSession: boolean) => Promise<void>;
  signOut: () => void; retryBootstrap: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);
const readStorage = () => { try { return sessionStorage.getItem(SESSION_KEY); } catch { return null; } };
const writeStorage = (v: string | null) => { try { if (v) sessionStorage.setItem(SESSION_KEY, v); else sessionStorage.removeItem(SESSION_KEY); } catch { /* ignore */ } };

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [bootstrap, setBootstrap] = useState<UiBootstrapResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [authenticated, setAuthenticated] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const signOut = useCallback(() => { setApiToken(null); writeStorage(null); setAuthenticated(false); }, []);
  useEffect(() => { setOnUnauthorized(signOut); return () => setOnUnauthorized(null); }, [signOut]);

  const init = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const boot = await api.bootstrap();
      setBootstrap(boot);
      if (!boot.auth_required) { setApiToken(null); setAuthenticated(true); return; }
      const stored = readStorage();
      if (stored) {
        try { await api.metrics(stored); setApiToken(stored); setAuthenticated(true); return; }
        catch { writeStorage(null); setApiToken(null); }
      }
      setAuthenticated(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to connect to rsandboxd controller');
      setAuthenticated(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void init(); }, [init]);

  const signIn = useCallback(async (token: string, persistSession: boolean) => {
    const trimmed = token.trim();
    if (!trimmed) throw new ApiError(400, 'EMPTY_TOKEN', 'API token cannot be empty');
    await api.metrics(trimmed);
    setApiToken(trimmed);
    writeStorage(persistSession ? trimmed : null);
    setAuthenticated(true);
  }, []);

  return (
    <AuthContext.Provider value={{ bootstrap, loading, authenticated, error, signIn, signOut, retryBootstrap: init }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
