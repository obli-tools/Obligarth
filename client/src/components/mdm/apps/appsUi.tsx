import { useRef, type ReactNode } from 'react';
import toast from 'react-hot-toast';
import { isStepUpHandled } from '@/api/client';
import { apiErrorMessage } from '@/utils/apiError';
import { Button } from '@/components/common/Button';

// Small pieces shared by the console of the apps (P0-7 T9): pills, the error toast, the deadlines of a signature, and
// a file picker without a visible native control.

export type PillTone = 'gray' | 'green' | 'amber' | 'red' | 'blue' | 'violet';

const PILL: Record<PillTone, string> = {
  gray: 'bg-gray-400/10 text-gray-400',
  green: 'bg-green-400/10 text-green-400',
  amber: 'bg-amber-400/10 text-amber-400',
  red: 'bg-red-400/10 text-red-400',
  blue: 'bg-blue-400/10 text-blue-400',
  violet: 'bg-violet-400/10 text-violet-400',
};

export function Pill({ tone = 'gray', children, title }: { tone?: PillTone; children: ReactNode; title?: string }) {
  return <span title={title} className={`inline-flex items-center whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-medium ${PILL[tone]}`}>{children}</span>;
}

/** A clickable pill (a choice among a few values, in place of a native select). */
export function ChoicePill({ active, onClick, children, disabled }: { active: boolean; onClick: () => void; children: ReactNode; disabled?: boolean }) {
  return (
    <button type="button" aria-pressed={active} disabled={disabled} onClick={onClick}
      className={`rounded-full px-3 py-1 text-xs font-medium transition-colors coarse:min-h-10 disabled:opacity-50 ${active ? 'bg-accent text-white' : 'bg-bg-tertiary text-text-muted hover:text-text-primary hover:bg-bg-hover'}`}>
      {children}
    </button>
  );
}

export function errorToast(err: unknown): void {
  if (!isStepUpHandled(err)) toast.error(apiErrorMessage(err), { duration: 8000 });
}

const DAY = 86_400_000;

/** The tone of a signing deadline: red within 7 days (or past), amber within 30, gray beyond (or unknown). */
export function expiryTone(iso: string | null | undefined, now = Date.now()): PillTone {
  if (!iso) return 'gray';
  const left = Date.parse(iso) - now;
  if (!Number.isFinite(left)) return 'gray';
  if (left <= 7 * DAY) return 'red';
  if (left <= 30 * DAY) return 'amber';
  return 'gray';
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB'];
  let v = n;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u += 1; }
  return `${v < 10 && u > 0 ? v.toFixed(1) : Math.round(v)} ${units[u]}`;
}

export const formatDay = (iso: string | null | undefined): string => {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleDateString();
};

/** A button that opens the file chooser (the input itself stays hidden). */
export function FilePickButton({ accept, onFile, children, disabled, variant = 'secondary', testId }: {
  accept?: string; onFile: (f: File) => void; children: ReactNode; disabled?: boolean; variant?: 'primary' | 'secondary' | 'ghost'; testId?: string;
}) {
  const input = useRef<HTMLInputElement>(null);
  return (
    <>
      <input ref={input} type="file" accept={accept} className="hidden" data-testid={testId}
        onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; if (f) onFile(f); }} />
      <Button size="sm" variant={variant} disabled={disabled} onClick={() => input.current?.click()}>{children}</Button>
    </>
  );
}
