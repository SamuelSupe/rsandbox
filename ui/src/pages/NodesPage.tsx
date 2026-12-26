import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Server, Cpu, ShieldCheck, HardDrive, ChevronDown, ChevronRight, PauseCircle, PlayCircle } from 'lucide-react';
import { api } from '../api/client';
import type { NodeRecord } from '../api/types';
import { usePolledData } from '../hooks/usePolled';
import { useAuth } from '../state/auth';
import { useToast } from '../state/toast';
import { NodeStateBadge } from '../components/StatusBadge';
import { ConfirmModal } from '../components/SlideOver';
import { CopyButton } from '../components/CopyButton';
import { Badge, Btn, Card, EmptyState, ProgressBar } from '../components/ui';
import { formatBytes, formatRelativeTime, shortDigest } from '../utils/format';

export function NodesPage() {
  const { isAdmin } = useAuth();
  const { pushError, pushSuccess } = useToast();
  const { data: nodes, loading, reload } = usePolledData((sig) => api.listNodes(sig), {
    initial: [] as NodeRecord[], errorTitle: 'Failed to load nodes', dedupeKey: 'nodes-load',
  });
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [drainTarget, setDrainTarget] = useState<NodeRecord | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const runNodeAction = async (node: NodeRecord, action: 'drain' | 'uncordon') => {
    setBusyId(node.node_id);
    try {
      if (action === 'drain') {
        await api.drainNode(node.node_id);
        pushSuccess('Node drained', `${node.node_id} marked as Draining; active sandboxes evicted.`);
        setDrainTarget(null);
      } else {
        await api.uncordonNode(node.node_id);
        pushSuccess('Node uncordoned', `${node.node_id} is Ready to accept workloads.`);
      }
      reload();
    } catch (err) {
      pushError(`${action === 'drain' ? 'Drain' : 'Uncordon'} failed`, err);
    } finally { setBusyId(null); }
  };

  const readyCount = nodes.filter((n) => n.state === 'ready').length;
  const totalSlots = nodes.reduce((s, n) => s + n.max_sandboxes, 0);
  const activeSlots = nodes.reduce((s, n) => s + n.active_sandboxes, 0);
  const cgroupNodes = nodes.filter((n) => n.capabilities.cgroup_v2).length;

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        {[
          { label: 'Ready Nodes', val: <><span className="text-emerald-500">{readyCount}</span> / {nodes.length}</> },
          { label: 'Cluster Slot Utilization', val: `${activeSlots} / ${totalSlots}` },
          { label: 'cgroups v2 Capable Nodes', val: `${cgroupNodes} / ${nodes.length}` },
        ].map((s) => (
          <Card key={s.label} className="p-4">
            <div className="text-xs text-slate-500 dark:text-slate-400">{s.label}</div>
            <div className="mt-1 font-mono text-xl font-semibold">{s.val}</div>
          </Card>
        ))}
      </div>

      {loading && nodes.length === 0 ? (
        <Card><EmptyState description="Loading worker nodes…" /></Card>
      ) : nodes.length === 0 ? (
        <Card>
          <EmptyState className="p-10" description={<>
            No worker nodes registered yet. Start a worker via <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5">rsandboxd worker</code> or run in <code className="rounded bg-slate-100 dark:bg-slate-800 px-1.5 py-0.5">rsandboxd standalone</code>.
          </>} />
        </Card>
      ) : (
        <div className="space-y-3">
          {nodes.map((node) => {
            const isOpen = !!expanded[node.node_id];
            const slotPct = node.max_sandboxes > 0 ? Math.min(100, Math.round((node.active_sandboxes / node.max_sandboxes) * 100)) : 0;
            const cachePct = node.cache_budget_bytes > 0 ? Math.min(100, Math.round((node.cache_used_bytes / node.cache_budget_bytes) * 100)) : 0;
            const labels = Object.entries(node.labels ?? {});
            const c = node.capabilities;
            return (
              <Card key={node.node_id} className="overflow-hidden">
                <div className="p-4 flex flex-wrap items-center justify-between gap-4">
                  <div className="flex items-start gap-3 min-w-0">
                    <button type="button" onClick={() => setExpanded((p) => ({ ...p, [node.node_id]: !p[node.node_id] }))} className="mt-0.5 rounded p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer" aria-label="Toggle node details">
                      {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                    </button>
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <Server className="h-4 w-4 text-sky-500 shrink-0" />
                        <span className="font-mono text-sm font-semibold">{node.node_id}</span>
                        <NodeStateBadge state={node.state} />
                        {node.cordoned && node.state !== 'draining' && <Badge tone="amber" className="!text-[10px]">cordoned</Badge>}
                        <span className="rounded border border-hairline px-1.5 py-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">{c.os}/{c.arch} · proto v{c.worker_protocol}</span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[11px]">
                        <Badge tone={c.linux_namespaces ? 'emerald' : 'slate'}><ShieldCheck className="h-3 w-3" /> Linux NS {c.linux_namespaces ? 'On' : 'Off'}</Badge>
                        <Badge tone={c.rootless_overlay ? 'emerald' : 'slate'}>OverlayFS {c.rootless_overlay ? 'On' : 'Off'}</Badge>
                        <Badge mono tone={c.cgroup_v2 ? 'cyan' : 'slate'}><Cpu className="h-3 w-3" /> cgroups v2: {c.cgroup_v2 ? c.cgroup_controllers.join(',') || 'active' : 'unavailable'}</Badge>
                        <span className="text-slate-400 font-mono ml-1">HB {formatRelativeTime(node.last_heartbeat_at)}</span>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-5">
                    <div className="w-36">
                      <div className="flex justify-between text-[11px] font-mono mb-1"><span className="text-slate-500">Slots</span><span>{node.active_sandboxes}/{node.max_sandboxes}</span></div>
                      <ProgressBar pct={slotPct} color={slotPct >= 85 ? 'bg-amber-500' : 'bg-emerald-500'} />
                    </div>
                    <div className="w-40">
                      <div className="flex justify-between text-[11px] font-mono mb-1">
                        <span className="text-slate-500 inline-flex items-center gap-1"><HardDrive className="h-3 w-3" /> RO Cache</span>
                        <span>{formatBytes(node.cache_used_bytes)} / {formatBytes(node.cache_budget_bytes)}</span>
                      </div>
                      <ProgressBar pct={cachePct} color="bg-sky-500" />
                    </div>
                    {isAdmin && (node.state === 'draining' || node.cordoned
                      ? <Btn variant="emeraldSoft" disabled={busyId === node.node_id} onClick={() => void runNodeAction(node, 'uncordon')}><PlayCircle className="h-3.5 w-3.5" /> Uncordon</Btn>
                      : <Btn variant="amber" disabled={busyId === node.node_id} onClick={() => setDrainTarget(node)}><PauseCircle className="h-3.5 w-3.5" /> Drain</Btn>)}
                  </div>
                </div>

                {isOpen && (
                  <div className="border-t border-hairline bg-slate-50/70 dark:bg-[#0e1219] px-5 py-4 grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Endpoints &amp; Labels</div>
                      <div className="font-mono text-[11px]"><span className="text-slate-500">RPC:</span> {node.rpc_url}</div>
                      <div className="font-mono text-[11px]"><span className="text-slate-500">Direct:</span> {node.direct_url ?? '—'}</div>
                      <div className="pt-1 flex flex-wrap gap-1.5">
                        {labels.length === 0 ? <span className="text-slate-400">No labels</span>
                          : labels.map(([k, v]) => <span key={k} className="rounded border border-hairline bg-white dark:bg-[#12161f] px-1.5 py-0.5 font-mono text-[11px]">{k}={v}</span>)}
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Local Cached Images ({node.images.length})</div>
                      {node.images.length === 0 ? <div className="text-slate-400">No local images reported</div> : (
                        <div className="space-y-1 max-h-32 overflow-y-auto">
                          {node.images.map((img) => {
                            const dig = node.image_digests?.[img];
                            return (
                              <div key={img} className="flex items-center justify-between gap-2 font-mono text-[11px]">
                                <span className="truncate font-medium">{img}</span>
                                {dig && <span className="inline-flex items-center gap-1 text-slate-400">{shortDigest(dig, 10)}<CopyButton value={dig} /></span>}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    <div className="space-y-1.5">
                      <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">Warm / Cached Sandboxes ({node.cached_sandboxes.length}) &amp; Datasets ({node.cached_datasets.length})</div>
                      <div className="flex flex-wrap gap-1.5 max-h-32 overflow-y-auto">
                        {node.cached_sandboxes.length === 0 ? <span className="text-slate-400">No cached sandboxes</span>
                          : node.cached_sandboxes.map((sid) => (
                            <Link key={sid} to={`/sandboxes/${encodeURIComponent(sid)}`} className="rounded border border-hairline bg-white dark:bg-[#12161f] px-1.5 py-0.5 font-mono text-[11px] text-emerald-600 dark:text-emerald-400 hover:underline">{sid}</Link>
                          ))}
                      </div>
                      {node.cached_datasets.length > 0 && (
                        <div className="pt-1 flex flex-wrap gap-1">
                          {node.cached_datasets.map((ds) => <Badge key={ds} mono tone="sky" className="!text-[10px]">{ds}</Badge>)}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </Card>
            );
          })}
        </div>
      )}

      <ConfirmModal
        open={!!drainTarget} onClose={() => setDrainTarget(null)}
        onConfirm={() => drainTarget && void runNodeAction(drainTarget, 'drain')}
        title={`Drain worker node ${drainTarget?.node_id ?? ''}?`}
        description="Draining prevents new sandbox placements on this node and triggers eviction/migration of running sandboxes. You can re-enable scheduling anytime with Uncordon."
        confirmLabel="Drain Node" danger busy={busyId === drainTarget?.node_id}
      />
    </div>
  );
}
