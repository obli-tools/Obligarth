import type { ReactNode } from 'react';
import { ArrowDown, ArrowUp } from 'lucide-react';

// Small pieces shared by the tabs of the Updates page (P0-8 T7): version ordering and a sortable column header.

/** Orders dotted versions numerically (17.10 after 17.9); null last. */
export function compareVersions(a: string | null | undefined, b: string | null | undefined): number {
  if (a == null || b == null) return a == null ? (b == null ? 0 : 1) : -1;
  const pa = a.split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = b.split(/[^0-9]+/).filter(Boolean).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d;
  }
  return a.localeCompare(b);
}

export type SortDir = 'asc' | 'desc';
export interface SortState<K extends string> { key: K; dir: SortDir }

export function nextSort<K extends string>(cur: SortState<K>, key: K): SortState<K> {
  return cur.key === key ? { key, dir: cur.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: 'desc' };
}

/** A column header that sorts the list (aria-sort on the cell, arrow on the active column). */
export function SortTh<K extends string>({ sort, k, onSort, children, className = '' }: {
  sort: SortState<K>; k: K; onSort: (k: K) => void; children: ReactNode; className?: string;
}) {
  const active = sort.key === k;
  return (
    <th className={`font-medium px-3 py-2 ${className}`} aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button type="button" onClick={() => onSort(k)}
        className={`inline-flex items-center gap-1 hover:text-text-primary ${active ? 'text-text-primary' : ''}`}>
        {children}
        {active && (sort.dir === 'asc' ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
      </button>
    </th>
  );
}

export const pct = (n: number, total: number): string => (total ? `${Math.round((n / total) * 1000) / 10} %` : '—');
