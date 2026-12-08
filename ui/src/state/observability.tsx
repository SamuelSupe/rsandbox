import React, { createContext, useCallback, useContext, useState } from 'react';

const STORAGE_KEY = 'rsandbox_ui_obs_links';
export interface ObservabilityLinks { grafanaUrl: string; traceUrlTemplate: string; }

interface ObservabilityContextValue {
  links: ObservabilityLinks; saveLinks: (next: ObservabilityLinks) => void;
  buildTraceUrl: (requestId?: string) => string | null; safeGrafanaUrl: string | null;
  settingsOpen: boolean; setSettingsOpen: (open: boolean) => void;
}

const ObservabilityContext = createContext<ObservabilityContextValue | null>(null);

export function sanitizeHttpUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.toString() : null;
  } catch { return null; }
}

function loadInitialLinks(): ObservabilityLinks {
  try {
    const p = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '{}') as Partial<ObservabilityLinks>;
    return {
      grafanaUrl: typeof p.grafanaUrl === 'string' ? p.grafanaUrl : '',
      traceUrlTemplate: typeof p.traceUrlTemplate === 'string' ? p.traceUrlTemplate : '',
    };
  } catch { return { grafanaUrl: '', traceUrlTemplate: '' }; }
}

export function ObservabilityProvider({ children }: { children: React.ReactNode }) {
  const [links, setLinks] = useState<ObservabilityLinks>(loadInitialLinks);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const saveLinks = useCallback((next: ObservabilityLinks) => {
    const clean = { grafanaUrl: next.grafanaUrl.trim(), traceUrlTemplate: next.traceUrlTemplate.trim() };
    setLinks(clean);
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(clean)); } catch { /* ignore */ }
  }, []);

  const buildTraceUrl = useCallback((requestId?: string): string | null => {
    const tpl = links.traceUrlTemplate.trim();
    if (!requestId || !tpl) return null;
    const enc = encodeURIComponent(requestId);
    const candidate = tpl.includes('{request_id}')
      ? tpl.replace(/\{request_id\}/g, enc)
      : `${tpl}${tpl.includes('?') ? '&' : '?'}request_id=${enc}`;
    return sanitizeHttpUrl(candidate);
  }, [links.traceUrlTemplate]);

  return (
    <ObservabilityContext.Provider value={{ links, saveLinks, buildTraceUrl, safeGrafanaUrl: sanitizeHttpUrl(links.grafanaUrl), settingsOpen, setSettingsOpen }}>
      {children}
    </ObservabilityContext.Provider>
  );
}

export function useObservability(): ObservabilityContextValue {
  const ctx = useContext(ObservabilityContext);
  if (!ctx) throw new Error('useObservability must be used inside ObservabilityProvider');
  return ctx;
}
