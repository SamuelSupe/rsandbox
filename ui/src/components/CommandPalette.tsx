import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  Box,
  CornerDownLeft,
  Layers,
  LayoutDashboard,
  Plug,
  Search,
  Server,
  Sliders,
} from 'lucide-react';
import { api } from '../api/client';
import type { ImageManifest, NodeRecord, SandboxInstance, SandboxProfile } from '../api/types';

interface PaletteEntry {
  id: string;
  group: string;
  label: string;
  meta?: string;
  path: string;
  icon: 'overview' | 'sandbox' | 'node' | 'image' | 'profile' | 'type' | 'audit';
}

const STATIC_NAV: PaletteEntry[] = [
  { id: 'nav-overview', group: 'Navigation', label: 'Cluster Overview', path: '/', icon: 'overview' },
  { id: 'nav-sandboxes', group: 'Navigation', label: 'Sandboxes', path: '/sandboxes', icon: 'sandbox' },
  { id: 'nav-nodes', group: 'Navigation', label: 'Worker Nodes', path: '/nodes', icon: 'node' },
  { id: 'nav-images', group: 'Navigation', label: 'Images & OCI Registry', path: '/images', icon: 'image' },
  { id: 'nav-profiles', group: 'Navigation', label: 'Profiles', path: '/profiles', icon: 'profile' },
  { id: 'nav-types', group: 'Navigation', label: 'Sandbox Types & MCP', path: '/types', icon: 'type' },
  { id: 'nav-audit', group: 'Navigation', label: 'Audit & Prometheus Metrics', path: '/audit', icon: 'audit' },
];

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [sandboxes, setSandboxes] = useState<SandboxInstance[]>([]);
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [profiles, setProfiles] = useState<SandboxProfile[]>([]);
  const [images, setImages] = useState<ImageManifest[]>([]);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;
    openerRef.current = document.activeElement as HTMLElement | null;
    setQuery('');
    setSelectedIdx(0);
    window.setTimeout(() => inputRef.current?.focus(), 0);
    const ac = new AbortController();
    void Promise.allSettled([
      api.listSandboxes(ac.signal),
      api.listNodes(ac.signal),
      api.listProfiles(ac.signal),
      api.listImages(ac.signal),
    ]).then(([s, n, p, i]) => {
      if (ac.signal.aborted) return;
      if (s.status === 'fulfilled') setSandboxes(s.value);
      if (n.status === 'fulfilled') setNodes(n.value);
      if (p.status === 'fulfilled') setProfiles(p.value);
      if (i.status === 'fulfilled') setImages(i.value);
    });
    return () => {
      ac.abort();
      openerRef.current?.focus?.();
    };
  }, [open]);

  const entries = useMemo(() => {
    const all: PaletteEntry[] = [
      ...STATIC_NAV,
      ...sandboxes.slice(0, 50).map((s) => ({
        id: `sbx-${s.id}`,
        group: 'Sandboxes',
        label: s.name ? `${s.name} (${s.id})` : s.id,
        meta: `${s.state} · ${s.profile}`,
        path: `/sandboxes/${encodeURIComponent(s.id)}`,
        icon: 'sandbox' as const,
      })),
      ...nodes.map((n) => ({
        id: `node-${n.node_id}`,
        group: 'Nodes',
        label: n.node_id,
        meta: `${n.state} · ${n.active_sandboxes}/${n.max_sandboxes}`,
        path: '/nodes',
        icon: 'node' as const,
      })),
      ...profiles.map((p) => ({
        id: `prof-${p.name}`,
        group: 'Profiles',
        label: p.name,
        meta: `image=${p.image}`,
        path: '/profiles',
        icon: 'profile' as const,
      })),
      ...images.map((im) => ({
        id: `img-${im.name}`,
        group: 'Images',
        label: im.name,
        meta: im.oci_reference ?? im.source,
        path: '/images',
        icon: 'image' as const,
      })),
    ];

    const q = query.trim().toLowerCase();
    if (!q) return all.slice(0, 14);
    return all
      .filter(
        (e) =>
          e.label.toLowerCase().includes(q) ||
          (e.meta && e.meta.toLowerCase().includes(q)) ||
          e.group.toLowerCase().includes(q),
      )
      .slice(0, 18);
  }, [query, sandboxes, nodes, profiles, images]);

  useEffect(() => {
    setSelectedIdx(0);
  }, [query]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setSelectedIdx((i) => (entries.length === 0 ? 0 : Math.min(entries.length - 1, i + 1)));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setSelectedIdx((i) => Math.max(0, i - 1));
      } else if (e.key === 'Enter' && entries[selectedIdx]) {
        e.preventDefault();
        navigate(entries[selectedIdx].path);
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, entries, selectedIdx, navigate, onClose]);

  if (!open) return null;

  const activeEntry = entries[selectedIdx];
  const activeOptionId = activeEntry ? `palette-opt-${activeEntry.id}` : undefined;

  const renderIcon = (kind: PaletteEntry['icon']) => {
    const cls = 'h-4 w-4 text-slate-400 shrink-0';
    switch (kind) {
      case 'overview':
        return <LayoutDashboard className={cls} />;
      case 'sandbox':
        return <Box className={cls} />;
      case 'node':
        return <Server className={cls} />;
      case 'image':
        return <Layers className={cls} />;
      case 'profile':
        return <Sliders className={cls} />;
      case 'type':
        return <Plug className={cls} />;
      case 'audit':
        return <Activity className={cls} />;
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/60 pt-[12vh] px-4 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Quick jump command palette"
        className="surface-card w-full max-w-xl rounded-xl shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-hairline px-4 py-3">
          <Search className="h-4 w-4 text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls="command-palette-listbox"
            aria-activedescendant={activeOptionId}
            aria-autocomplete="list"
            aria-label="Jump to sandbox, node, image, profile, or page"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to sandbox, node, image, profile, or page…"
            className="w-full bg-transparent text-sm focus:outline-none"
          />
          <kbd className="rounded border border-hairline px-1.5 py-0.5 text-[10px] font-mono text-slate-500 dark:text-slate-400">
            ESC
          </kbd>
        </div>
        <div
          id="command-palette-listbox"
          role="listbox"
          aria-label="Quick jump results"
          className="max-h-80 overflow-y-auto py-1.5"
        >
          {entries.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-slate-500">No matches found</div>
          ) : (
            entries.map((entry, idx) => (
              <button
                key={entry.id}
                id={`palette-opt-${entry.id}`}
                role="option"
                aria-selected={idx === selectedIdx}
                type="button"
                onMouseEnter={() => setSelectedIdx(idx)}
                onClick={() => {
                  navigate(entry.path);
                  onClose();
                }}
                className={`flex w-full items-center justify-between gap-3 px-4 py-2 text-left text-sm cursor-pointer ${
                  idx === selectedIdx
                    ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                    : 'hover:bg-slate-100 dark:hover:bg-slate-800/60'
                }`}
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  {renderIcon(entry.icon)}
                  <span className="truncate font-medium">{entry.label}</span>
                  <span className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-slate-400 shrink-0">
                    {entry.group}
                  </span>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {entry.meta && (
                    <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      {entry.meta}
                    </span>
                  )}
                  {idx === selectedIdx && <CornerDownLeft className="h-3.5 w-3.5 opacity-70" />}
                </div>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
