import type { NodeState, SandboxState } from '../api/types';

const SANDBOX_STYLE: Record<
  SandboxState,
  { label: string; dot: string; bg: string; pulse?: boolean }
> = {
  running: {
    label: 'Running',
    dot: 'bg-emerald-500',
    bg: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/25',
  },
  warm_pooled: {
    label: 'Warm Pooled',
    dot: 'bg-cyan-500',
    bg: 'bg-cyan-500/12 text-cyan-700 dark:text-cyan-300 border-cyan-500/25',
  },
  created: {
    label: 'Created',
    dot: 'bg-sky-500',
    bg: 'bg-sky-500/12 text-sky-700 dark:text-sky-300 border-sky-500/25',
  },
  provisioning: {
    label: 'Provisioning',
    dot: 'bg-amber-500',
    bg: 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/25',
    pulse: true,
  },
  hibernating: {
    label: 'Hibernating',
    dot: 'bg-amber-500',
    bg: 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/25',
    pulse: true,
  },
  hibernated: {
    label: 'Hibernated',
    dot: 'bg-indigo-400',
    bg: 'bg-indigo-500/12 text-indigo-700 dark:text-indigo-300 border-indigo-500/25',
  },
  stopping: {
    label: 'Stopping',
    dot: 'bg-amber-500',
    bg: 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/25',
    pulse: true,
  },
  stopped: {
    label: 'Stopped',
    dot: 'bg-slate-400',
    bg: 'bg-slate-500/12 text-slate-600 dark:text-slate-300 border-slate-500/25',
  },
  migrating: {
    label: 'Migrating',
    dot: 'bg-amber-500',
    bg: 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/25',
    pulse: true,
  },
  terminating: {
    label: 'Terminating',
    dot: 'bg-rose-500',
    bg: 'bg-rose-500/12 text-rose-700 dark:text-rose-300 border-rose-500/25',
    pulse: true,
  },
  terminated: {
    label: 'Terminated',
    dot: 'bg-slate-500',
    bg: 'bg-slate-500/10 text-slate-500 dark:text-slate-400 border-slate-500/20',
  },
  failed: {
    label: 'Failed',
    dot: 'bg-rose-500',
    bg: 'bg-rose-500/12 text-rose-700 dark:text-rose-300 border-rose-500/30',
  },
};

const NODE_STYLE: Record<NodeState, { label: string; dot: string; bg: string }> = {
  ready: {
    label: 'Ready',
    dot: 'bg-emerald-500',
    bg: 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 border-emerald-500/25',
  },
  draining: {
    label: 'Draining',
    dot: 'bg-amber-500',
    bg: 'bg-amber-500/12 text-amber-700 dark:text-amber-300 border-amber-500/25',
  },
  offline: {
    label: 'Offline',
    dot: 'bg-rose-500',
    bg: 'bg-rose-500/12 text-rose-700 dark:text-rose-300 border-rose-500/30',
  },
};

export function SandboxStateBadge({ state }: { state: SandboxState }) {
  const cfg = SANDBOX_STYLE[state] ?? {
    label: state,
    dot: 'bg-slate-400',
    bg: 'bg-slate-500/10 text-slate-400 border-slate-500/20',
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${cfg.bg}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${cfg.dot} ${cfg.pulse ? 'animate-pulse' : ''}`}
      />
      {cfg.label}
    </span>
  );
}

export function NodeStateBadge({ state }: { state: NodeState }) {
  const cfg = NODE_STYLE[state] ?? NODE_STYLE.offline;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${cfg.bg}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${cfg.dot}`} />
      {cfg.label}
    </span>
  );
}
