import type { TFunction } from 'i18next';
import type { FormPath, JsonValue } from '@obligarth/shared';

// =============================================================================
// The common shape of the primitives of the generated forms (lot P0-2, reused
// by P0-7 and P0-3): a field reads its value at a path of a root value (an
// item's values) and writes the whole root back, through getAt, setAt and
// deleteAt of shared formValues.ts. A field never rebuilds the root from a
// schema: what it does not touch stays as it is, in its order, so that a form
// opened and saved without a change gives back the same value.
// =============================================================================

export interface PathFieldProps {
  /** The root value the field reads and writes. */
  root: JsonValue | undefined;
  /** Where the field's value is in the root. */
  path: FormPath;
  /** The new root (undefined when the root itself was removed). */
  onChange: (root: JsonValue | undefined) => void;
  disabled?: boolean;
  /** The accessible name of the control (the visible label is the caller's). */
  label?: string;
}

/** The input style of the console. */
export const fieldCls = 'w-full rounded border border-border bg-bg-secondary px-2 py-1.5 text-sm text-text-primary disabled:opacity-60';

/** A choice chip (the console never shows a native select). */
export const chipCls = (active: boolean): string =>
  `rounded-full px-2.5 py-1 text-xs coarse:py-2 transition-colors disabled:opacity-50 ${active ? 'bg-accent/15 text-accent' : 'bg-bg-tertiary text-text-muted hover:text-text-primary'}`;

/** A small text button (add, remove, replace). */
export const linkBtnCls = 'inline-flex items-center gap-1 text-xs text-accent hover:underline disabled:opacity-50 disabled:no-underline coarse:min-h-9';

export const isJsonObject = (v: unknown): v is Record<string, JsonValue> => !!v && typeof v === 'object' && !Array.isArray(v);

/** Same JSON value (key order included). */
export const sameJson = (a: unknown, b: unknown): boolean => a === b || JSON.stringify(a) === JSON.stringify(b);

/** A value as short text (a chip, a default shown). */
export function shortJson(v: JsonValue | undefined): string {
  if (v === undefined) return '';
  if (typeof v === 'string') return v;
  const s = JSON.stringify(v);
  return s.length > 60 ? `${s.slice(0, 57)}…` : s;
}

/** The size of a number of bytes, for a person (units translated: policies.form.size.*). */
export function formatBytes(n: number, t: TFunction): string {
  if (n < 1024) return t('policies.form.size.bytes', { n }) || `${n} B`;
  if (n < 1024 * 1024) return t('policies.form.size.kb', { n: (n / 1024).toFixed(1) }) || `${(n / 1024).toFixed(1)} KB`;
  return t('policies.form.size.mb', { n: (n / (1024 * 1024)).toFixed(1) }) || `${(n / (1024 * 1024)).toFixed(1)} MB`;
}
