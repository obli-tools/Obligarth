import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';

// The adoption over time as stacked bars in SVG (no chart library): one bar per day, one segment per series (a
// major version), the share of the day's devices. Accessible: the figure has a title and a description, and every
// bar carries its own title with the counts of the day.

export interface TrendDay { day: string; values: Record<string, number> }

export interface TrendBarsProps {
  days: TrendDay[];
  /** The series in stacking order (bottom first). */
  series: string[];
  /** Label of a series in the legend and the titles. */
  seriesLabel?: (s: string) => string;
  title: string;
  height?: number;
}

// Distinct hues that read on the dark and the light theme (Tailwind 400/500 steps).
const COLORS = ['#60a5fa', '#34d399', '#fbbf24', '#f472b6', '#a78bfa', '#f87171', '#2dd4bf', '#94a3b8'];
export const trendColor = (i: number): string => COLORS[i % COLORS.length];

export function TrendBars({ days, series, seriesLabel = (s) => s, title, height = 140 }: TrendBarsProps) {
  const { t } = useTranslation();
  const width = Math.max(days.length, 1) * 8;
  const bars = useMemo(() => days.map((d) => {
    const total = series.reduce((n, s) => n + (d.values[s] ?? 0), 0);
    let y = height;
    const segs = series.map((s, i) => {
      const v = d.values[s] ?? 0;
      const h = total ? (v / total) * height : 0;
      y -= h;
      return { s, i, v, y, h };
    }).filter((x) => x.h > 0);
    return { day: d.day, total, segs };
  }), [days, series, height]);

  const desc = t('osUpdates.trend.description', { days: days.length }) || `Share of the devices per major version, ${days.length} days`;
  return (
    <figure className="space-y-2">
      <svg role="img" aria-label={`${title}. ${desc}`} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none"
        className="block h-36 w-full rounded-lg bg-bg-tertiary/40" data-testid="os-trend">
        <title>{title}</title>
        <desc>{desc}</desc>
        {bars.map((b, x) => (
          <g key={b.day} transform={`translate(${x * 8 + 1},0)`}>
            <title>{`${b.day} · ${b.segs.map((sg) => `${seriesLabel(sg.s)}: ${sg.v}`).join(', ') || '0'}`}</title>
            {b.segs.map((sg) => <rect key={sg.s} x={0} y={sg.y} width={6} height={sg.h} fill={trendColor(sg.i)} rx={1} />)}
          </g>
        ))}
      </svg>
      <figcaption className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-text-muted">
        {series.map((s, i) => (
          <span key={s} className="inline-flex items-center gap-1.5">
            <span aria-hidden className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: trendColor(i) }} />
            {seriesLabel(s)}
          </span>
        ))}
        {days.length > 0 && <span className="ml-auto tabular-nums">{days[0].day} → {days[days.length - 1].day}</span>}
      </figcaption>
    </figure>
  );
}
