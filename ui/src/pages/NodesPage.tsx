import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Server,
  Cpu,
  ShieldCheck,
  HardDrive,
  ChevronDown,
  ChevronRight,
  PauseCircle,
  PlayCircle,
} from 'lucide-react';
import { api } from '../api/client';
import type { NodeRecord } from '../api/types';
import { usePolling } from '../state/polling';
import { useToast } from '../state/toast';
import { NodeStateBadge } from '../components/StatusBadge';
import { ConfirmModal } from '../components/SlideOver';
import { CopyButton } from '../components/CopyButton';
import { formatBytes, formatRelativeTime, shortDigest } from '../utils/format';

export function NodesPage() {
  const { tick, markUpdated } = usePolling();
  const { pushError, pushSuccess } = useToast();
  const [nodes, setNodes] = useState<NodeRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [drainTarget, setDrainTarget] = useState<NodeRecord | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = async () => {
    try {
      const list = await api.listNodes();
      setNodes(list);
      markUpdated();
    } catch (err) {
      pushError('Failed to load nodes', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tick]);

  const handleDrain = async (node: NodeRecord) => {
    setBusyId(node.node_id);
    try {
      await api.drainNode(node.node_id);
      pushSuccess('Node drained', `${node.node_id} marked as Draining; active sandboxes evicted.`);
      setDrainTarget(null);
      await load();
    } catch (err) {
      pushError('Drain failed', err);
    } finally {
      setBusyId(null);
    }
  };

  const handleUncordon = async (node: NodeRecord) => {
    setBusyId(node.node_id);
    try {
      await api.uncordonNode(node.node_id);
      pushSuccess('Node uncordoned', `${node.node_id} is Ready to accept workloads.`);
      await load();
    } catch (err) {
      pushError('Uncordon failed', err);
    } finally {
      setBusyId(null);
    }
  };

  const readyCount = nodes.filter((n) => n.state === 'ready').length;
  const totalSlots = nodes.reduce((s, n) => s + n.max_sandboxes, 0);
  const activeSlots = nodes.reduce((s, n) => s + n.active_sandboxes, 0);

  return (
    <div className="space-y-4">
      {/* Summary Header */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="surface-card rounded-xl p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Ready Nodes</div>
          <div className="mt-1 font-mono text-xl font-semibold">
            <span className="text-emerald-500">{readyCount}</span> / {nodes.length}
          </div>
        </div>
        <div className="surface-card rounded-xl p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">Cluster Slot Utilization</div>
          <div className="mt-1 font-mono text-xl font-semibold">
            {activeSlots} / {totalSlots}
          </div>
        </div>
        <div className="surface-card rounded-xl p-4">
          <div className="text-xs text-slate-500 dark:text-slate-400">cgroups v2 Capable Nodes</div>
          <div className="mt-1 font-mono text-xl font-semibold">
            {nodes.filter((n) => n.capabilities.cgroup_v2).length} / {nodes.length}
          </div>
        </div>
      </div>

      {/* Node List */}
      {loading && nodes.length === 0 ? (
        <div className="surface-card rounded-xl p-8 text-center text-xs text-slate-500">
          Loading worker nodes…
        </div>
      ) : nodes.length === 0 ? (
        <div className="surface-card rounded-xl p-10 text-center text-xs text-slate-500">
          No worker nodes registered yet. Start a worker via{' '}
          <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5">
            rsandboxd worker
          </code>{' '}
          or run in{' '}
          <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5">
            rsandboxd standalone
          </code>
          .
        </div>
      ) : (
        <div className="space-y-3">
          {nodes.map((node) => {
            const isOpen = !!expanded[node.node_id];
            const slotPct =
              node.max_sandboxes > 0
                ? Math.min(100, Math.round((node.active_sandboxes / node.max_sandboxes) * 100))
                : 0;
            const cachePct =
              node.cache_budget_bytes > 0
                ? Math.min(100, Math.round((node.cache_used_bytes / node.cache_budget_bytes) * 100))
                : 0;
            const labels = Object.entries(node.labels ?? {});

            return (
              <div key={node.node_id} className="surface-card rounded-xl overflow-hidden">
                <div className="p-4 flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-start gap-3 min-w-0">
                    <button
                      type="button"
                      onClick={() =>
                        setExpanded((prev) => ({ ...prev, [node.node_id]: !prev[node.node_id] }))
                      }
                      className="mt-0.5 rounded p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      aria-label="Toggle node details"
                    >
                      {isOpen ? (
                        <ChevronDown className="h-4 w-4" />
                      ) : (
                        <ChevronRight className="h-4 w-4" />
                      )}
                    </button>

                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Server className="h-4 w-4 text-sky-500 shrink-0" />
                        <span className="font-mono text-sm font-semibold">{node.node_id}</span>
                        <NodeStateBadge state={node.state} />
                        <span className="rounded border border-hairline px-1.5 py-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                          {node.capabilities.os}/{node.capabilities.arch} · proto v
                          {node.capabilities.worker_protocol}
                        </span>
                      </div>

                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px]">
                        <span
                          className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 border ${
                            node.capabilities.linux_namespaces
                              ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                              : 'border-slate-500/20 bg-slate-500/10 text-slate-500'
                          }`}
                        >
                          <ShieldCheck className="h-3 w-3" />
                          Linux NS {node.capabilities.linux_namespaces ? 'On' : 'Off'}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 border ${
                            node.capabilities.rootless_overlay
                              ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                              : 'border-slate-500/20 bg-slate-500/10 text-slate-500'
                          }`}
                        >
                          OverlayFS {node.capabilities.rootless_overlay ? 'On' : 'Off'}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 border font-mono ${
                            node.capabilities.cgroup_v2
                              ? 'border-cyan-500/25 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300'
                              : 'border-slate-500/20 bg-slate-500/10 text-slate-500'
                          }`}
                        >
                          <Cpu className="h-3 w-3" />
                          cgroups v2:{' '}
                          {node.capabilities.cgroup_v2
                            ? node.capabilities.cgroup_controllers.join(',') || 'active'
                            : 'unavailable'}
                        </span>
                        <span className="text-slate-400 font-mono ml-1">
                          HB {formatRelativeTime(node.last_heartbeat_at)}
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Capacity Bars & Controls */}
                  <div className="flex flex-wrap items-center gap-5">
                    <div className="w-36">
                      <div className="flex justify-between text-[11px] font-mono mb-1">
                        <span className="text-slate-500">Slots</span>
                        <span>
                          {node.active_sandboxes}/{node.max_sandboxes}
                        </span>
                      </div>
                      <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                        <div
                          className={`h-full rounded-full ${slotPct >= 85 ? 'bg-amber-500' : 'bg-emerald-500'}`}
                          style={{ width: `${slotPct}%` }}
                        />
                      </div>
                    </div>

                    <div className="w-40">
                      <div className="flex justify-between text-[11px] font-mono mb-1">
                        <span className="text-slate-500 inline-flex items-center gap-1">
                          <HardDrive className="h-3 w-3" /> RO Cache
                        </span>
                        <span>
                          {formatBytes(node.cache_used_bytes)} / {formatBytes(node.cache_budget_bytes)}
                        </span>
                      </div>
                      <div className="h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                        <div
                          className="h-full rounded-full bg-sky-500"
                          style={{ width: `${cachePct}%` }}
                        />
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {node.state === 'draining' ? (
                        <button
                          type="button"
                          disabled={busyId === node.node_id}
                          onClick={() => void handleUncordon(node)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer"
                        >
                          <PlayCircle className="h-3.5 w-3.5" />
                          Uncordon
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={busyId === node.node_id}
                          onClick={() => setDrainTarget(node)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-xs font-medium text-amber-700 dark:text-amber-300 hover:bg-amber-500/20 disabled:opacity-50 cursor-pointer"
                        >
                          <PauseCircle className="h-3.5 w-3.5" />
                          Drain
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                {isOpen && (
                  <div className="border-t border-hairline bg-slate-50/70 dark:bg-[#0e1219] px-5 py-4 grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                        Endpoints &amp; Labels
                      </div>
                      <div className="font-mono text-[11px] flex items-center gap-1">
                        <span className="text-slate-500">RPC:</span> {node.rpc_url}
                      </div>
                      <div className="font-mono text-[11px] flex items-center gap-1">
                        <span className="text-slate-500">Direct:</span>{' '}
                        {node.direct_url ?? '—'}
                      </div>
                      <div className="pt-1 flex flex-wrap gap-1.5">
                        {labels.length === 0 ? (
                          <span className="text-slate-400">No labels</span>
                        ) : (
                          labels.map(([k, v]) => (
                            <span
                              key={k}
                              className="rounded border border-hairline bg-white dark:bg-[#12161f] px-1.5 py-0.5 font-mono text-[11px]"
                            >
                              {k}={v}
                            </span>
                          ))
                        )}
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                        Local Cached Images ({node.images.length})
                      </div>
                      {node.images.length === 0 ? (
                        <div className="text-slate-400">No local images reported</div>
                      ) : (
                        <div className="space-y-1 max-h-32 overflow-y-auto">
                          {node.images.map((img) => {
                            const dig = node.image_digests?.[img];
                            return (
                              <div key={img} className="flex items-center justify-between gap-2 font-mono text-[11px]">
                                <span className="truncate font-medium">{img}</span>
                                {dig && (
                                  <span className="inline-flex items-center gap-1 text-slate-400">
                                    {shortDigest(dig, 10)}
                                    <CopyButton value={dig} />
                                  </span>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                        Warm / Cached Sandboxes ({node.cached_sandboxes.length}) &amp; Datasets ({node.cached_datasets.length})
                      </div>
                      <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto">
                        {node.cached_sandboxes.length === 0 ? (
                          <span className="text-slate-400">No cached sandboxes</span>
                        ) : (
                          node.cached_sandboxes.map((sid) => (
                            <Link
                              key={sid}
                              to={`/sandboxes/${encodeURIComponent(sid)}`}
                              className="rounded border border-hairline bg-white dark:bg-[#12161f] px-1.5 py-0.5 font-mono text-[11px] text-emerald-600 dark:text-emerald-400 hover:underline"
                            >
                              {sid}
                            </Link>
                          ))
                        )}
                      </div>
                      {node.cached_datasets.length > 0 && (
                        <div className="pt-1 flex flex-wrap gap-1">
                          {node.cached_datasets.map((ds) => (
                            <span
                              key={ds}
                              className="rounded bg-sky-500/10 border border-sky-500/20 px-1.5 py-0.5 font-mono text-[10px] text-sky-600 dark:text-sky-300"
                            >
                              {ds}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <ConfirmModal
        open={!!drainTarget}
        onClose={() => setDrainTarget(null)}
        onConfirm={() => drainTarget && void handleDrain(drainTarget)}
        title={`Drain worker node ${drainTarget?.node_id ?? ''}?`}
        description="Draining prevents new sandbox placements on this node and triggers eviction/migration of running sandboxes. You can re-enable scheduling anytime with Uncordon."
        confirmLabel="Drain Node"
        danger
        busy={busyId === drainTarget?.node_id}
      />
    </div>
  );
}
