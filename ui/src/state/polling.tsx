import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { api, describeError, isAbortError } from '../api/client';
import type { ReadinessResponse } from '../api/types';
import { useAuth } from './auth';
import { useToast } from './toast';

export type PollIntervalMs = 0 | 3000 | 10000 | 30000;
export type ConnectionState = 'connecting' | 'online' | 'degraded' | 'offline';

interface PollingContextValue {
  intervalMs: PollIntervalMs;
  setIntervalMs: (ms: PollIntervalMs) => void;
  tick: number;
  lastUpdated: Date | null;
  readiness: ReadinessResponse | null;
  connectionState: ConnectionState;
  connectionError: string | null;
  triggerRefresh: () => void;
  markUpdated: () => void;
  reportReachabilityFailure: (err: unknown) => void;
  reportReachabilitySuccess: () => void;
}

const PollingContext = createContext<PollingContextValue | null>(null);

export function PollingProvider({ children }: { children: React.ReactNode }) {
  const { authenticated } = useAuth();
  const { pushSuccess } = useToast();

  const [intervalMs, setIntervalMs] = useState<PollIntervalMs>(10000);
  const [tick, setTick] = useState(0);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [connectionState, setConnectionState] = useState<ConnectionState>('connecting');
  const [connectionError, setConnectionError] = useState<string | null>(null);

  const wasOfflineRef = useRef(false);

  const triggerRefresh = useCallback(() => {
    setTick((t) => t + 1);
  }, []);

  const markUpdated = useCallback(() => {
    setLastUpdated(new Date());
  }, []);

  const reportReachabilityFailure = useCallback((err: unknown) => {
    if (isAbortError(err)) return;
    wasOfflineRef.current = true;
    setConnectionState('offline');
    setConnectionError(describeError(err));
  }, []);

  const reportReachabilitySuccess = useCallback(() => {
    if (wasOfflineRef.current) {
      wasOfflineRef.current = false;
      pushSuccess('Controller connection restored', 'Live telemetry and API polling resumed.');
    }
    setConnectionError(null);
    setConnectionState((prev) => (prev === 'offline' || prev === 'connecting' ? 'online' : prev));
  }, [pushSuccess]);

  // Periodic polling (paused automatically while tab is hidden)
  useEffect(() => {
    if (!authenticated || intervalMs === 0) return;
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        setTick((t) => t + 1);
      }
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [authenticated, intervalMs]);

  // Immediate refresh on browser network reconnect or returning to visible tab after error
  useEffect(() => {
    if (!authenticated) return;
    const onOnline = () => setTick((t) => t + 1);
    const onVisibility = () => {
      if (document.visibilityState === 'visible' && wasOfflineRef.current) {
        setTick((t) => t + 1);
      }
    };
    window.addEventListener('online', onOnline);
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      window.removeEventListener('online', onOnline);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [authenticated]);

  // Single authoritative /v1/readyz check shared across Layout & Overview (eliminates duplicate calls)
  useEffect(() => {
    if (!authenticated) return;
    const ac = new AbortController();
    void api
      .readyz(ac.signal)
      .then((r) => {
        if (ac.signal.aborted) return;
        setReadiness(r);
        setConnectionError(null);
        if (wasOfflineRef.current) {
          wasOfflineRef.current = false;
          pushSuccess('Controller connection restored', `Connected to ${r.controller_id}`);
        }
        setConnectionState(r.ok ? 'online' : 'degraded');
      })
      .catch((err) => {
        if (ac.signal.aborted || isAbortError(err)) return;
        setReadiness(null);
        wasOfflineRef.current = true;
        setConnectionState('offline');
        setConnectionError(describeError(err));
      });
    return () => ac.abort();
  }, [authenticated, tick, pushSuccess]);

  const ctxValue = useMemo(
    () => ({
      intervalMs,
      setIntervalMs,
      tick,
      lastUpdated,
      readiness,
      connectionState,
      connectionError,
      triggerRefresh,
      markUpdated,
      reportReachabilityFailure,
      reportReachabilitySuccess,
    }),
    [
      intervalMs,
      tick,
      lastUpdated,
      readiness,
      connectionState,
      connectionError,
      triggerRefresh,
      markUpdated,
      reportReachabilityFailure,
      reportReachabilitySuccess,
    ],
  );

  return <PollingContext.Provider value={ctxValue}>{children}</PollingContext.Provider>;
}

export function usePolling(): PollingContextValue {
  const ctx = useContext(PollingContext);
  if (!ctx) throw new Error('usePolling must be used inside PollingProvider');
  return ctx;
}
