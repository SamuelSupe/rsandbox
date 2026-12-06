import React, { createContext, useCallback, useContext, useState } from 'react';

const STORAGE_KEY = 'rsandbox_ui_obs_links';

export interface ObservabilityLinks {
  grafanaUrl: string;
  traceUrlTemplate: string;
}

interface ObservabilityContextValue {
  links: ObservabilityLinks;
  saveLinks: (next: ObservabilityLinks) => void;
  buildTraceUrl: (requestId?: string) => string | null;
  safeGrafanaUrl: string | null;
  settingsOpen: boolean;
  setSettingsOpen: (open: boolean) => void;
}

const ObservabilityContext = createContext<ObservabilityContextValue | null>(null);

export function sanitizeHttpUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
  } catch {
    // invalid URL
  }
  return null;
}

function loadInitialLinks(): ObservabilityLinks {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<ObservabilityLinks>;
      return {
        grafanaUrl: typeof parsed.grafanaUrl === 'string' ? parsed.grafanaUrl : '',
        traceUrlTemplate:
          typeof parsed.traceUrlTemplate === 'string' ? parsed.traceUrlTemplate : '',
      };
    }
  } catch {
    // ignore
  }
  return { grafanaUrl: '', traceUrlTemplate: '' };
}

export function ObservabilityProvider({ children }: { children: React.ReactNode }) {
  const [links, setLinks] = useState<ObservabilityLinks>(loadInitialLinks);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const saveLinks = useCallback((next: ObservabilityLinks) => {
    const clean: ObservabilityLinks = {
      grafanaUrl: next.grafanaUrl.trim(),
      traceUrlTemplate: next.traceUrlTemplate.trim(),
    };
    setLinks(clean);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(clean));
    } catch {
      // ignore
    }
  }, []);

  const safeGrafanaUrl = sanitizeHttpUrl(links.grafanaUrl);

  const buildTraceUrl = useCallback(
    (requestId?: string): string | null => {
      if (!requestId || !links.traceUrlTemplate.trim()) return null;
      const tpl = links.traceUrlTemplate.trim();
      const candidate = tpl.includes('{request_id}')
        ? tpl.replace(/\{request_id\}/g, encodeURIComponent(requestId))
        : `${tpl}${tpl.includes('?') ? '&' : '?'}request_id=${encodeURIComponent(requestId)}`;
      return sanitizeHttpUrl(candidate);
    },
    [links.traceUrlTemplate],
  );

  return (
    <ObservabilityContext.Provider
      value={{
        links,
        saveLinks,
        buildTraceUrl,
        safeGrafanaUrl,
        settingsOpen,
        setSettingsOpen,
      }}
    >
      {children}
    </ObservabilityContext.Provider>
  );
}

export function useObservability(): ObservabilityContextValue {
  const ctx = useContext(ObservabilityContext);
  if (!ctx) throw new Error('useObservability must be used inside ObservabilityProvider');
  return ctx;
}
