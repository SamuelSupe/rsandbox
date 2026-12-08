import React from 'react';
import { AlertTriangle, ChevronDown, ChevronRight, RefreshCw, Search } from 'lucide-react';

export type BtnVariant = 'primary' | 'secondary' | 'danger' | 'dangerSoft' | 'amber' | 'sky' | 'emeraldSoft' | 'ghost';
export type Tone = 'slate' | 'emerald' | 'rose' | 'amber' | 'sky' | 'indigo' | 'cyan';

const BTN_CLS: Record<BtnVariant, string> = {
  primary: 'bg-emerald-600 text-white hover:bg-emerald-500',
  secondary: 'border border-hairline text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800',
  danger: 'bg-rose-600 text-white hover:bg-rose-500',
  dangerSoft: 'border border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300 hover:bg-rose-500/20',
  amber: 'border border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300 hover:bg-amber-500/20',
  sky: 'border border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/20',
  emeraldSoft: 'border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20',
  ghost: 'text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-800 dark:hover:text-slate-100',
};
const BTN_SZ = { xs: 'px-2 py-1 text-[11px] rounded-md', sm: 'px-2.5 py-1.5 text-xs rounded-lg', md: 'px-3.5 py-1.5 text-xs rounded-lg' };

export const TONE_CLS: Record<Tone, string> = {
  slate: 'bg-slate-500/10 border-slate-500/20 text-slate-600 dark:text-slate-300',
  emerald: 'bg-emerald-500/12 border-emerald-500/25 text-emerald-700 dark:text-emerald-300',
  rose: 'bg-rose-500/12 border-rose-500/30 text-rose-700 dark:text-rose-300',
  amber: 'bg-amber-500/12 border-amber-500/30 text-amber-700 dark:text-amber-300',
  sky: 'bg-sky-500/12 border-sky-500/25 text-sky-700 dark:text-sky-300',
  indigo: 'bg-indigo-500/12 border-indigo-500/25 text-indigo-700 dark:text-indigo-300',
  cyan: 'bg-cyan-500/12 border-cyan-500/25 text-cyan-700 dark:text-cyan-300',
};

const CTRL_BASE =
  'w-full rounded-lg border border-hairline bg-slate-50 dark:bg-[#0b0d12] px-2.5 py-1.5 text-xs focus:border-emerald-500 focus:outline-none disabled:opacity-50';

export function Btn({
  variant = 'secondary', size = 'sm', className = '', type = 'button', ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: BtnVariant; size?: keyof typeof BTN_SZ }) {
  return (
    <button
      type={type}
      className={`inline-flex items-center justify-center gap-1.5 font-medium whitespace-nowrap transition-colors disabled:opacity-50 cursor-pointer ${BTN_CLS[variant]} ${BTN_SZ[size]} ${className}`}
      {...rest}
    />
  );
}

export function Input({ mono, className = '', ...rest }: React.InputHTMLAttributes<HTMLInputElement> & { mono?: boolean }) {
  return <input className={`${CTRL_BASE} ${mono ? 'font-mono' : ''} ${className}`} {...rest} />;
}

export function Select({ mono, className = '', ...rest }: React.SelectHTMLAttributes<HTMLSelectElement> & { mono?: boolean }) {
  return <select className={`${CTRL_BASE} ${mono ? 'font-mono' : ''} ${className}`} {...rest} />;
}

export function Textarea({ mono, className = '', ...rest }: React.TextareaHTMLAttributes<HTMLTextAreaElement> & { mono?: boolean }) {
  return <textarea className={`${CTRL_BASE} ${mono ? 'font-mono' : ''} ${className}`} {...rest} />;
}

export function Field({
  label, required, hint, right, htmlFor, className = '', children,
}: {
  label: React.ReactNode; required?: boolean; hint?: React.ReactNode; right?: React.ReactNode;
  htmlFor?: string; className?: string; children: React.ReactNode;
}) {
  return (
    <div className={className}>
      <label htmlFor={htmlFor} className="flex items-center justify-between gap-2 text-xs font-medium mb-1">
        <span>{label}{required && <span className="text-rose-500 ml-0.5">*</span>}</span>
        {right && <span className="text-[10px] font-mono text-slate-400">{right}</span>}
      </label>
      {children}
      {hint && <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">{hint}</p>}
    </div>
  );
}

export function CheckBox({
  checked, onChange, label, title, className = '',
}: {
  checked: boolean; onChange: (checked: boolean) => void; label: React.ReactNode; title?: string; className?: string;
}) {
  return (
    <label className={`inline-flex items-center gap-2 text-xs cursor-pointer select-none ${className}`} title={title}>
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}</span>
    </label>
  );
}

export function Card({ className = '', children, ...rest }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={`surface-card rounded-xl ${className}`} {...rest}>{children}</div>;
}

export function Badge({
  tone = 'slate', mono, pill, className = '', children,
}: {
  tone?: Tone; mono?: boolean; pill?: boolean; className?: string; children: React.ReactNode;
}) {
  return (
    <span className={`inline-flex items-center gap-1 border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${pill ? 'rounded-full px-2' : 'rounded'} ${mono ? 'font-mono' : ''} ${TONE_CLS[tone]} ${className}`}>
      {children}
    </span>
  );
}

export function ErrorBanner({
  message, title, tone = 'rose', onRetry, retryLabel = 'Retry', className = '',
}: {
  message: string; title?: string; tone?: 'rose' | 'amber'; onRetry?: () => void; retryLabel?: string; className?: string;
}) {
  const cls = tone === 'amber'
    ? 'border-amber-500/35 bg-amber-500/10 text-amber-800 dark:text-amber-200'
    : 'border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300';
  return (
    <div role="alert" className={`rounded-xl border px-4 py-3 text-xs flex flex-wrap items-center justify-between gap-3 ${cls} ${className}`}>
      <div className="flex items-start gap-2 min-w-0">
        <AlertTriangle className={`h-4 w-4 shrink-0 mt-0.5 ${tone === 'amber' ? 'text-amber-500' : 'text-rose-500'}`} />
        <div className="min-w-0">
          {title && <div className="font-semibold">{title}</div>}
          <div className="break-words">{message}</div>
        </div>
      </div>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1 font-medium text-white cursor-pointer shrink-0 ${tone === 'amber' ? 'bg-amber-600 hover:bg-amber-500' : 'bg-rose-600 hover:bg-rose-500'}`}
        >
          <RefreshCw className="h-3 w-3" /> {retryLabel}
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  icon, title, description, action, className = 'p-8',
}: {
  icon?: React.ReactNode; title?: React.ReactNode; description: React.ReactNode; action?: React.ReactNode; className?: string;
}) {
  return (
    <div className={`text-center text-xs text-slate-500 dark:text-slate-400 space-y-2 ${className}`}>
      {icon && <div className="flex justify-center text-slate-400">{icon}</div>}
      {title && <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">{title}</div>}
      <div>{description}</div>
      {action && <div className="pt-1">{action}</div>}
    </div>
  );
}

export function ModeToggle<T extends string>({
  options, value, onChange, solid, className = '',
}: {
  options: { value: T; label: React.ReactNode; icon?: React.ReactNode }[];
  value: T; onChange: (v: T) => void; solid?: boolean; className?: string;
}) {
  return (
    <div className={`inline-flex rounded-lg border border-hairline p-0.5 text-[11px] ${className}`}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          onClick={() => onChange(o.value)}
          className={`inline-flex items-center gap-1 rounded-md px-2.5 py-1 cursor-pointer transition-colors ${
            value === o.value
              ? solid
                ? 'bg-emerald-600 text-white font-medium'
                : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-medium'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
          }`}
        >
          {o.icon}
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Tabs<T extends string>({
  tabs, value, onChange, ariaLabel, className = '',
}: {
  tabs: { id: T; label: React.ReactNode; icon?: React.ReactNode }[];
  value: T; onChange: (v: T) => void; ariaLabel: string; className?: string;
}) {
  return (
    <div role="tablist" aria-label={ariaLabel} className={`inline-flex rounded-lg border border-hairline bg-white dark:bg-[#12161f] p-0.5 text-xs ${className}`}>
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={value === tab.id}
          onClick={() => onChange(tab.id)}
          className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 font-medium cursor-pointer ${
            value === tab.id
              ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
              : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
          }`}
        >
          {tab.icon}
          {tab.label}
        </button>
      ))}
    </div>
  );
}

export function PageHeader({ left, right, className = '' }: { left: React.ReactNode; right?: React.ReactNode; className?: string }) {
  return (
    <div className={`flex flex-wrap items-center justify-between gap-3 ${className}`}>
      <div className="flex flex-wrap items-center gap-2 min-w-0">{left}</div>
      {right && <div className="flex flex-wrap items-center gap-2 shrink-0">{right}</div>}
    </div>
  );
}

export function SearchInput({
  value, onChange, placeholder, ariaLabel, className = 'w-full sm:w-72', mono,
}: {
  value: string; onChange: (v: string) => void; placeholder: string; ariaLabel?: string; className?: string; mono?: boolean;
}) {
  return (
    <div className={`relative ${className}`}>
      <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
      <input
        type="text"
        aria-label={ariaLabel ?? placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className={`w-full rounded-lg border border-hairline bg-white dark:bg-[#12161f] pl-8 pr-3 py-1.5 text-xs focus:border-emerald-500 focus:outline-none ${mono ? 'font-mono' : ''}`}
      />
    </div>
  );
}

export function Collapsible({
  title, open, onToggle, icon, children,
}: {
  title: React.ReactNode; open: boolean; onToggle: () => void; icon?: React.ReactNode; children: React.ReactNode;
}) {
  return (
    <div className="rounded-xl border border-hairline overflow-hidden">
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center justify-between px-3.5 py-2.5 text-left font-medium bg-slate-50/70 dark:bg-[#0e1219] cursor-pointer text-xs"
      >
        <span className="inline-flex items-center gap-1.5">{icon}{title}</span>
        {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
      </button>
      {open && <div className="p-3.5 space-y-3 border-t border-hairline">{children}</div>}
    </div>
  );
}

export function ProgressBar({ pct, color = 'bg-emerald-500' }: { pct: number; color?: string }) {
  return (
    <div className="h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
      <div className={`h-full rounded-full transition-all duration-300 ${color}`} style={{ width: `${Math.min(100, Math.max(0, pct))}%` }} />
    </div>
  );
}
