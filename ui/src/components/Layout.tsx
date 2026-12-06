import React, { useEffect, useState } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import {
  Activity,
  Box,
  Crown,
  ExternalLink,
  Globe,
  Layers,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Sliders,
  Sun,
  WifiOff,
  X,
} from 'lucide-react';
import { useAuth } from '../state/auth';
import { useI18n } from '../state/i18n';
import { useObservability, sanitizeHttpUrl } from '../state/observability';
import { usePolling, type PollIntervalMs } from '../state/polling';
import { useTheme } from '../state/theme';
import { useToast } from '../state/toast';
import { CommandPalette } from './CommandPalette';
import { formatRelativeTime } from '../utils/format';

const NAV_ITEMS = [
  { to: '/', key: 'nav.overview', icon: LayoutDashboard, end: true },
  { to: '/sandboxes', key: 'nav.sandboxes', icon: Box, end: false },
  { to: '/nodes', key: 'nav.nodes', icon: Server, end: false },
  { to: '/images', key: 'nav.images', icon: Layers, end: false },
  { to: '/profiles', key: 'nav.profiles', icon: Sliders, end: false },
  { to: '/types', key: 'nav.types', icon: Plug, end: false },
  { to: '/audit', key: 'nav.audit', icon: Activity, end: false },
];

export function Layout({ children }: { children: React.ReactNode }) {
  const { bootstrap, signOut } = useAuth();
  const {
    intervalMs,
    setIntervalMs,
    triggerRefresh,
    readiness,
    connectionState,
    connectionError,
    lastUpdated,
  } = usePolling();
  const { theme, toggleTheme } = useTheme();
  const { lang, toggleLang, t } = useI18n();
  const { links, saveLinks, settingsOpen, setSettingsOpen, safeGrafanaUrl } = useObservability();
  const toast = useToast();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [draftGrafana, setDraftGrafana] = useState(links.grafanaUrl);
  const [draftTrace, setDraftTrace] = useState(links.traceUrlTemplate);

  useEffect(() => {
    if (settingsOpen) {
      setDraftGrafana(links.grafanaUrl);
      setDraftTrace(links.traceUrlTemplate);
    }
  }, [settingsOpen, links]);

  // Close mobile drawer automatically on route change
  useEffect(() => {
    setMobileNavOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === 'Escape' && mobileNavOpen) {
        setMobileNavOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [mobileNavOpen]);

  const currentSection = (() => {
    if (location.pathname === '/' || location.pathname === '') return t('section.overview');
    if (location.pathname.startsWith('/sandboxes/')) return t('section.workbench');
    const matched = NAV_ITEMS.find((n) => !n.end && location.pathname.startsWith(n.to));
    return matched ? t(matched.key) : t('section.controlPlane');
  })();

  const isHa = (readiness?.ha_mode ?? bootstrap?.ha_mode) === 'postgres_active_active';

  const renderSidebarContent = (isCompact: boolean, isMobileDrawer: boolean) => (
    <>
      <div className="flex h-12 items-center justify-between border-b border-hairline px-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-600 dark:text-emerald-400 font-mono text-xs font-bold">
            rs
          </div>
          {!isCompact && (
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold tracking-tight leading-none">
                rsandboxd
              </div>
              <div className="mt-0.5 text-[10px] font-mono text-slate-500 dark:text-slate-400">
                v{bootstrap?.version ?? '0.1.0'}
              </div>
            </div>
          )}
        </div>
        {isMobileDrawer ? (
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="rounded p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
            aria-label="Close navigation menu"
          >
            <X className="h-4 w-4" />
          </button>
        ) : (
          <button
            type="button"
            onClick={() => setCollapsed((v) => !v)}
            className="rounded p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
            title={isCompact ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-label={isCompact ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {isCompact ? (
              <PanelLeftOpen className="h-4 w-4" />
            ) : (
              <PanelLeftClose className="h-4 w-4" />
            )}
          </button>
        )}
      </div>

      <nav aria-label="Primary navigation" className="flex-1 space-y-0.5 overflow-y-auto p-2">
        {NAV_ITEMS.map(({ to, key, icon: Icon, end }) => {
          const label = t(key);
          return (
            <NavLink
              key={to}
              to={to}
              end={end}
              title={isCompact ? label : undefined}
              className={({ isActive }) =>
                `flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-colors ${
                  isActive
                    ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border border-emerald-500/25'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100 border border-transparent'
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              {!isCompact && <span className="truncate">{label}</span>}
            </NavLink>
          );
        })}
      </nav>

      <div className="border-t border-hairline p-2.5 text-[11px] text-slate-600 dark:text-slate-400">
        {!isCompact ? (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span>{t('topbar.objectStore')}</span>
              <span
                className={`font-mono ${
                  bootstrap?.store_configured
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-slate-500'
                }`}
              >
                {bootstrap?.store_configured ? t('topbar.enabled') : t('topbar.localOnly')}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span>{t('topbar.mcpHttp')}</span>
              <span
                className={`font-mono ${
                  bootstrap?.mcp_exposed
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-slate-500'
                }`}
              >
                {bootstrap?.mcp_exposed ? t('topbar.exposed') : t('topbar.disabled')}
              </span>
            </div>
            {readiness && (
              <div className="truncate font-mono text-[10px] text-slate-500 dark:text-slate-400 pt-1 border-t border-hairline">
                {readiness.controller_id}
              </div>
            )}
          </div>
        ) : (
          <div className="flex justify-center">
            <span
              className={`h-2 w-2 rounded-full ${
                connectionState === 'offline'
                  ? 'bg-rose-500 animate-pulse'
                  : connectionState === 'degraded'
                    ? 'bg-amber-500'
                    : 'bg-emerald-500'
              }`}
              title={readiness?.controller_id ?? connectionState}
            />
          </div>
        )}
      </div>
    </>
  );

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#f8fafc] dark:bg-[#0b0d12]">
      {/* Desktop Left Navigation Rail (visible on lg+, off-canvas drawer on narrow viewports) */}
      <aside
        className={`hidden lg:flex flex-col border-r border-hairline bg-white dark:bg-[#0f131b] transition-all duration-150 shrink-0 ${
          collapsed ? 'w-16' : 'w-56'
        }`}
      >
        {renderSidebarContent(collapsed, false)}
      </aside>

      {/* Mobile / Tablet Off-Canvas Navigation Drawer (< lg) */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden bg-black/60 backdrop-blur-[2px]">
          <aside
            role="dialog"
            aria-modal="true"
            aria-label="Navigation menu"
            className="flex h-full w-64 max-w-[80vw] flex-col border-r border-hairline bg-white dark:bg-[#0f131b] shadow-2xl"
          >
            {renderSidebarContent(false, true)}
          </aside>
          <button
            type="button"
            aria-label="Close navigation backdrop"
            className="flex-1 cursor-default"
            onClick={() => setMobileNavOpen(false)}
          />
        </div>
      )}

      {/* Main Column */}
      <div className="flex flex-1 flex-col min-w-0 overflow-hidden">
        {/* Top Utility Bar */}
        <header className="flex h-12 shrink-0 items-center justify-between gap-2 border-b border-hairline bg-white/85 dark:bg-[#0f131b]/90 px-3 sm:px-4 backdrop-blur-sm">
          <div className="flex items-center gap-2 sm:gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden rounded-lg border border-hairline p-1.5 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer shrink-0"
            >
              <Menu className="h-4 w-4" />
            </button>

            <h1 className="truncate text-sm font-semibold tracking-tight">{currentSection}</h1>

            {/* Truthful Connection / HA Topology Badge (never wraps across multiple lines) */}
            {connectionState === 'offline' ? (
              <button
                type="button"
                onClick={triggerRefresh}
                title={connectionError ?? 'Controller unreachable — click to retry'}
                className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/35 bg-rose-500/12 px-2.5 py-0.5 text-[11px] font-medium text-rose-700 dark:text-rose-300 whitespace-nowrap shrink-0 cursor-pointer hover:bg-rose-500/20"
              >
                <span className="h-1.5 w-1.5 rounded-full bg-rose-500 animate-pulse" />
                <span>Offline</span>
              </button>
            ) : connectionState === 'degraded' ? (
              <span className="hidden sm:inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/12 px-2.5 py-0.5 text-[11px] font-medium text-amber-800 dark:text-amber-300 whitespace-nowrap shrink-0">
                <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                <span>Degraded</span>
              </span>
            ) : (
              <div
                className={`hidden sm:inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium whitespace-nowrap shrink-0 ${
                  isHa
                    ? 'border-indigo-500/30 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                    : 'border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800/70 text-slate-700 dark:text-slate-300'
                }`}
              >
                {isHa ? (
                  <>
                    <Crown className="h-3 w-3 text-amber-500 shrink-0" />
                    <span>
                      PG HA · {readiness?.is_reconcile_leader ? 'Leader' : 'Standby'}
                      <span className="hidden xl:inline">
                        {' '}
                        · {readiness?.active_controllers ?? 1} Replicas
                      </span>
                    </span>
                  </>
                ) : (
                  <>
                    <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 shrink-0" />
                    <span className="hidden xl:inline">Local Single-Node</span>
                    <span className="xl:hidden">Local</span>
                  </>
                )}
              </div>
            )}

            {bootstrap && !bootstrap.auth_required && (
              <div
                className="hidden xl:inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-800 dark:text-amber-300 whitespace-nowrap shrink-0"
                title="Running without --api-token (loopback DNS-rebinding protection active)"
              >
                <ShieldAlert className="h-3 w-3 shrink-0" />
                <span>Local Dev (No Token)</span>
              </div>
            )}
          </div>

          <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
            {/* Global Search Trigger (icon on mobile, pill on md+) */}
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open quick jump command palette"
              className="inline-flex items-center gap-2 rounded-lg border border-hairline bg-slate-50 dark:bg-[#151a24] p-1.5 md:px-2.5 md:py-1 text-xs text-slate-600 dark:text-slate-400 hover:border-slate-400 dark:hover:border-slate-600 cursor-pointer"
            >
              <Search className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Quick jump…</span>
              <kbd className="hidden md:inline rounded border border-hairline px-1 text-[10px] font-mono">
                ⌘K
              </kbd>
            </button>

            {/* Auto-refresh selector */}
            <div className="inline-flex items-center rounded-lg border border-hairline bg-slate-50 dark:bg-[#151a24] text-xs">
              <button
                type="button"
                onClick={triggerRefresh}
                title={
                  lastUpdated
                    ? `Refresh now (last synced ${formatRelativeTime(lastUpdated.toISOString())})`
                    : 'Refresh now'
                }
                aria-label="Refresh now"
                className="px-2 py-1 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <RefreshCw className="h-3.5 w-3.5" />
              </button>
              <select
                aria-label="Auto refresh interval"
                value={intervalMs}
                onChange={(e) => setIntervalMs(Number(e.target.value) as PollIntervalMs)}
                className="border-l border-hairline bg-transparent px-1.5 py-1 text-[11px] font-mono text-slate-700 dark:text-slate-300 focus:outline-none cursor-pointer"
              >
                <option value={0} className="bg-white dark:bg-[#12161f]">
                  Off
                </option>
                <option value={3000} className="bg-white dark:bg-[#12161f]">
                  3s
                </option>
                <option value={10000} className="bg-white dark:bg-[#12161f]">
                  10s
                </option>
                <option value={30000} className="bg-white dark:bg-[#12161f]">
                  30s
                </option>
              </select>
            </div>

            {/* Observability Deep Links Trigger */}
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              title={t('topbar.obsSettings')}
              aria-label={t('topbar.obsSettings')}
              className={`rounded-lg border p-1.5 cursor-pointer ${
                safeGrafanaUrl || links.traceUrlTemplate
                  ? 'border-sky-500/35 bg-sky-500/10 text-sky-600 dark:text-sky-400'
                  : 'border-hairline text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Link2 className="h-3.5 w-3.5" />
            </button>

            {/* i18n Language Switcher (中文 / EN) */}
            <button
              type="button"
              onClick={toggleLang}
              title={lang === 'en' ? '切换为中文' : 'Switch to English'}
              aria-label={lang === 'en' ? 'Switch language to Chinese' : 'Switch language to English'}
              className="inline-flex items-center gap-1 rounded-lg border border-hairline px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <Globe className="h-3.5 w-3.5" />
              <span>{lang === 'en' ? 'EN' : '中文'}</span>
            </button>

            {/* Theme toggle */}
            <button
              type="button"
              onClick={toggleTheme}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              className="rounded-lg border border-hairline p-1.5 text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
            >
              {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            </button>

            {bootstrap?.auth_required && (
              <button
                type="button"
                onClick={signOut}
                title={t('topbar.signOut')}
                aria-label={t('topbar.signOut')}
                className="inline-flex items-center gap-1 rounded-lg border border-hairline p-1.5 md:px-2 md:py-1 text-xs text-slate-600 dark:text-slate-400 hover:bg-rose-500/10 hover:text-rose-600 dark:hover:text-rose-400 hover:border-rose-500/30 cursor-pointer"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span className="hidden md:inline">{t('topbar.signOut')}</span>
              </button>
            )}
          </div>
        </header>

        {/* Global Connection Lost Banner (auto-clears when controller recovers) */}
        {connectionState === 'offline' && (
          <div
            role="alert"
            className="shrink-0 border-b border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs text-rose-800 dark:text-rose-200 flex flex-wrap items-center justify-between gap-2"
          >
            <div className="flex items-center gap-2 min-w-0">
              <WifiOff className="h-3.5 w-3.5 text-rose-500 shrink-0" />
              <span className="truncate">
                <strong className="font-semibold">Controller unreachable</strong>
                {connectionError ? ` — ${connectionError}` : ''}
                {intervalMs > 0 ? ` (retrying every ${intervalMs / 1000}s)` : ''}
              </span>
            </div>
            <button
              type="button"
              onClick={triggerRefresh}
              className="inline-flex items-center gap-1 rounded-md bg-rose-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-rose-500 cursor-pointer shrink-0"
            >
              <RefreshCw className="h-3 w-3" />
              Retry now
            </button>
          </div>
        )}

        {/* Scrollable Workspace Area */}
        <main className="flex-1 overflow-y-auto p-3 sm:p-4 md:p-6">
          <div className="mx-auto max-w-[1440px]">{children}</div>
        </main>
      </div>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />

      {/* Observability Deep Links Settings Modal */}
      {settingsOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-[2px] p-4"
          onClick={() => setSettingsOpen(false)}
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-label={t('obs.title')}
            className="surface-card w-full max-w-lg rounded-xl p-5 shadow-2xl space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold">{t('obs.title')}</h2>
                <p className="mt-0.5 text-xs text-slate-500">{t('obs.subtitle')}</p>
              </div>
              <button
                type="button"
                onClick={() => setSettingsOpen(false)}
                className="rounded p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                aria-label={t('common.close')}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 text-xs">
              <div>
                <label className="block font-medium mb-1">{t('obs.grafanaLabel')}</label>
                <input
                  value={draftGrafana}
                  onChange={(e) => setDraftGrafana(e.target.value)}
                  placeholder="https://grafana.internal/d/rsandboxd-overview"
                  className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-3 py-1.5 font-mono text-xs"
                />
                <p className="mt-1 text-[11px] text-slate-500">{t('obs.grafanaHint')}</p>
              </div>
              <div>
                <label className="block font-medium mb-1">{t('obs.traceLabel')}</label>
                <input
                  value={draftTrace}
                  onChange={(e) => setDraftTrace(e.target.value)}
                  placeholder="https://jaeger.internal/trace/{request_id}"
                  className="w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0d1118] px-3 py-1.5 font-mono text-xs"
                />
                <p className="mt-1 text-[11px] text-slate-500">{t('obs.traceHint')}</p>
              </div>
              {draftGrafana.trim() && !sanitizeHttpUrl(draftGrafana) && (
                <div className="text-[11px] text-rose-500">
                  Grafana URL must start with http:// or https://
                </div>
              )}
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-hairline">
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setDraftGrafana('');
                    setDraftTrace('');
                  }}
                  className="rounded-lg border border-hairline px-2.5 py-1.5 text-xs text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  {t('obs.clear')}
                </button>
                {safeGrafanaUrl && (
                  <a
                    href={safeGrafanaUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-xs text-sky-600 dark:text-sky-400 hover:underline"
                  >
                    {t('obs.openGrafana')} <ExternalLink className="h-3 w-3" />
                  </a>
                )}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setSettingsOpen(false)}
                  className="rounded-lg border border-hairline px-3 py-1.5 text-xs hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  {t('common.cancel')}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    saveLinks({ grafanaUrl: draftGrafana, traceUrlTemplate: draftTrace });
                    toast.pushSuccess(t('obs.saved'));
                    setSettingsOpen(false);
                  }}
                  className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 cursor-pointer"
                >
                  {t('obs.save')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
