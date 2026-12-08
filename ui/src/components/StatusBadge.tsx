import type { NodeState, SandboxState } from '../api/types';
import { TONE_CLS, type Tone } from './ui';

const DOT: Record<Tone, string> = {
  emerald: 'bg-emerald-500', cyan: 'bg-cyan-500', sky: 'bg-sky-500',
  amber: 'bg-amber-500', indigo: 'bg-indigo-400', slate: 'bg-slate-400', rose: 'bg-rose-500',
};

const SBX: Record<SandboxState, [string, Tone, boolean?]> = {
  running: ['Running', 'emerald'], warm_pooled: ['Warm Pooled', 'cyan'], created: ['Created', 'sky'],
  provisioning: ['Provisioning', 'amber', true], hibernating: ['Hibernating', 'amber', true], hibernated: ['Hibernated', 'indigo'],
  stopping: ['Stopping', 'amber', true], stopped: ['Stopped', 'slate'], migrating: ['Migrating', 'amber', true],
  terminating: ['Terminating', 'rose', true], terminated: ['Terminated', 'slate'], failed: ['Failed', 'rose'],
};

const NODE: Record<NodeState, [string, Tone]> = {
  ready: ['Ready', 'emerald'], draining: ['Draining', 'amber'], offline: ['Offline', 'rose'],
};

function Pill({ label, tone, pulse }: { label: string; tone: Tone; pulse?: boolean }) {
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${TONE_CLS[tone]}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${DOT[tone]} ${pulse ? 'animate-pulse' : ''}`} />
      {label}
    </span>
  );
}

export function SandboxStateBadge({ state }: { state: SandboxState }) {
  const [label, tone, pulse] = SBX[state] ?? [state, 'slate'];
  return <Pill label={label} tone={tone} pulse={pulse} />;
}

export function NodeStateBadge({ state }: { state: NodeState }) {
  const [label, tone] = NODE[state] ?? NODE.offline;
  return <Pill label={label} tone={tone} />;
}
