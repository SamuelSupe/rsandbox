import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import { ApiError } from '../api/client';
import { useObservability } from './observability';
import { CheckCircle2, AlertTriangle, Info, X, Copy, Check, ExternalLink } from 'lucide-react';

export interface ToastItem {
  id: number;
  dedupeKey?: string;
  kind: 'success' | 'error' | 'info';
  title: string;
  detail?: string;
  requestId?: string;
}

interface ToastContextValue {
  pushSuccess: (title: string, detail?: string, dedupeKey?: string) => void;
  pushInfo: (title: string, detail?: string, dedupeKey?: string) => void;
  pushError: (title: string, err: unknown, dedupeKey?: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);
let nextToastId = 1;

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const { buildTraceUrl } = useObservability();

  const dismiss = useCallback((id: number) => {
    setItems((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const add = useCallback(
    (item: Omit<ToastItem, 'id'>, ttlMs = 5000) => {
      const id = nextToastId++;
      setItems((prev) => {
        const filtered = item.dedupeKey
          ? prev.filter((t) => t.dedupeKey !== item.dedupeKey)
          : prev;
        return [...filtered.slice(-3), { ...item, id }];
      });
      window.setTimeout(() => dismiss(id), ttlMs);
    },
    [dismiss],
  );

  const pushSuccess = useCallback(
    (title: string, detail?: string, dedupeKey?: string) =>
      add({ kind: 'success', title, detail, dedupeKey }, 4000),
    [add],
  );

  const pushInfo = useCallback(
    (title: string, detail?: string, dedupeKey?: string) =>
      add({ kind: 'info', title, detail, dedupeKey }, 4000),
    [add],
  );

  const pushError = useCallback(
    (title: string, err: unknown, dedupeKey?: string) => {
      if (err instanceof ApiError) {
        add(
          {
            kind: 'error',
            title: `${title} (${err.code})`,
            detail: err.message,
            requestId: err.requestId,
            dedupeKey,
          },
          8000,
        );
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        add({ kind: 'error', title, detail: msg, dedupeKey }, 7000);
      }
    },
    [add],
  );

  const ctxValue = useMemo(
    () => ({ pushSuccess, pushInfo, pushError }),
    [pushSuccess, pushInfo, pushError],
  );

  return (
    <ToastContext.Provider value={ctxValue}>
      {children}
      <div
        className="fixed right-4 bottom-4 z-50 flex w-[380px] max-w-[calc(100vw-2rem)] flex-col gap-2 pointer-events-none"
        aria-live="polite"
      >
        {items.map((item) => (
          <div
            key={item.id}
            role={item.kind === 'error' ? 'alert' : 'status'}
            className="pointer-events-auto surface-card rounded-lg p-3 shadow-xl flex items-start gap-2.5 text-sm"
          >
            {item.kind === 'success' && (
              <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0 mt-0.5" />
            )}
            {item.kind === 'error' && (
              <AlertTriangle className="h-4 w-4 text-rose-500 shrink-0 mt-0.5" />
            )}
            {item.kind === 'info' && <Info className="h-4 w-4 text-sky-500 shrink-0 mt-0.5" />}
            <div className="min-w-0 flex-1">
              <div className="font-medium leading-snug break-words">{item.title}</div>
              {item.detail && (
                <div className="mt-0.5 text-xs text-slate-600 dark:text-slate-400 break-words">
                  {item.detail}
                </div>
              )}
              {item.requestId && (
                <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(item.requestId!);
                      setCopiedId(item.id);
                      window.setTimeout(() => setCopiedId(null), 1500);
                    }}
                    className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-mono bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700 cursor-pointer"
                  >
                    req:{item.requestId.slice(0, 12)}
                    {copiedId === item.id ? (
                      <Check className="h-3 w-3 text-emerald-500" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                  </button>
                  {(() => {
                    const url = buildTraceUrl(item.requestId);
                    return url ? (
                      <a
                        href={url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium bg-sky-500/12 text-sky-700 dark:text-sky-300 hover:bg-sky-500/20"
                      >
                        Trace <ExternalLink className="h-3 w-3" />
                      </a>
                    ) : null;
                  })()}
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => dismiss(item.id)}
              className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
              aria-label="Dismiss notification"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used inside ToastProvider');
  return ctx;
}
