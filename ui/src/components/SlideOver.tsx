import React, { useEffect, useId, useRef } from 'react';
import { X } from 'lucide-react';
import { Btn } from './ui';

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function useDialogFocus(
  open: boolean,
  containerRef: React.RefObject<HTMLDivElement | null>,
  focusScopeRef: React.RefObject<HTMLDivElement | null>,
  onClose: () => void,
  canClose = true,
) {
  const onCloseRef = useRef(onClose);
  const canCloseRef = useRef(canClose);
  onCloseRef.current = onClose;
  canCloseRef.current = canClose;

  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    const timer = window.setTimeout(() => {
      const target =
        focusScopeRef.current?.querySelector<HTMLElement>('input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled])') ??
        focusScopeRef.current?.querySelector<HTMLElement>('button:not([disabled])');
      (target ?? containerRef.current)?.focus();
    }, 0);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && canCloseRef.current) {
        e.stopPropagation();
        onCloseRef.current();
      } else if (e.key === 'Tab' && containerRef.current) {
        const list = Array.from(containerRef.current.querySelectorAll<HTMLElement>(FOCUSABLE)).filter((el) => el.offsetParent !== null);
        if (list.length === 0) return;
        const first = list[0], last = list[list.length - 1], active = document.activeElement as HTMLElement | null;
        if (e.shiftKey && (!active || active === first || !containerRef.current.contains(active))) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && (!active || active === last || !containerRef.current.contains(active))) { e.preventDefault(); first.focus(); }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => { window.clearTimeout(timer); window.removeEventListener('keydown', onKey); prev?.focus?.(); };
  }, [open, containerRef, focusScopeRef]);
}

export function SlideOver({
  open, onClose, title, subtitle, widthClass = 'max-w-2xl', children,
}: {
  open: boolean; onClose: () => void; title: string; subtitle?: string; widthClass?: string; children: React.ReactNode;
}) {
  const titleId = useId();
  const panelRef = useRef<HTMLDivElement | null>(null);
  const bodyRef = useRef<HTMLDivElement | null>(null);
  useDialogFocus(open, panelRef, bodyRef, onClose);
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/60 backdrop-blur-[2px]">
      <div className="flex-1" onClick={onClose} />
      <div ref={panelRef} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={titleId} className={`relative flex h-full w-full ${widthClass} flex-col bg-white dark:bg-[#12161f] border-l border-hairline shadow-2xl`}>
        <div className="flex items-start justify-between gap-4 border-b border-hairline px-5 py-4">
          <div className="min-w-0">
            <h2 id={titleId} className="text-base font-semibold tracking-tight">{title}</h2>
            {subtitle && <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-400">{subtitle}</p>}
          </div>
          <button type="button" onClick={onClose} className="rounded-md p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer" aria-label="Close drawer">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div ref={bodyRef} className="flex-1 overflow-y-auto px-5 py-4">{children}</div>
      </div>
    </div>
  );
}

export function ConfirmModal({
  open, onClose, onConfirm, title, description, confirmLabel = 'Confirm', danger = false, busy = false, extra,
}: {
  open: boolean; onClose: () => void; onConfirm: () => void; title: string; description: string;
  confirmLabel?: string; danger?: boolean; busy?: boolean; extra?: React.ReactNode;
}) {
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  useDialogFocus(open, dialogRef, dialogRef, onClose, !busy);
  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-[2px]">
      <div ref={dialogRef} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={titleId} className="surface-card w-full max-w-md rounded-xl p-5 shadow-2xl">
        <h3 id={titleId} className="text-base font-semibold">{title}</h3>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">{description}</p>
        {extra && <div className="mt-3">{extra}</div>}
        <div className="mt-5 flex items-center justify-end gap-2">
          <Btn variant="secondary" disabled={busy} onClick={onClose}>Cancel</Btn>
          <Btn variant={danger ? 'danger' : 'primary'} size="md" disabled={busy} onClick={onConfirm}>{busy ? 'Working…' : confirmLabel}</Btn>
        </div>
      </div>
    </div>
  );
}
