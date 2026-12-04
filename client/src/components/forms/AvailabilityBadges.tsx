import { useTranslation } from 'react-i18next';
import type { AppleKeyBadge } from '@obligarth/shared';
import { trCode } from '@/utils/apiError';

const TONE: Record<AppleKeyBadge['kind'], string> = {
  min_os: 'bg-sky-400/10 text-sky-400',
  unsupported_os: 'bg-bg-tertiary text-text-muted',
  supervised: 'bg-violet-400/10 text-violet-400',
  no_user_enrollment: 'bg-amber-400/10 text-amber-400',
  deprecated: 'bg-red-400/10 text-red-400',
  unavailable: 'bg-bg-tertiary text-text-muted',
};

/** The text of a badge of a key (iOS x+, supervised, not in User Enrollment, deprecated, not on this device). */
export function badgeText(t: (k: string, o?: Record<string, unknown>) => string, b: AppleKeyBadge): string {
  switch (b.kind) {
    case 'min_os': return t('policies.form.badge.minOs', { os: b.os, version: b.version }) || `${b.os} ${b.version}+`;
    case 'unsupported_os': return t('policies.form.badge.unsupportedOs', { os: b.os }) || `Not on ${b.os}`;
    case 'supervised': return t('policies.form.badge.supervised') || 'Supervised';
    case 'no_user_enrollment': return t('policies.form.badge.noUserEnrollment') || 'Not in User Enrollment';
    case 'deprecated': return t('policies.form.badge.deprecated', { since: b.since }) || `Deprecated (${b.since})`;
    case 'unavailable': return trCode(`mdm.unavailable.${b.reason}`, t('policies.form.badge.unavailable') || 'Not on this device');
  }
}

/** The badges of a key, as small pills. A deprecated key is a badge only: it is still delivered. */
export function AvailabilityBadges({ badges }: { badges: readonly AppleKeyBadge[] }) {
  const { t } = useTranslation();
  if (!badges.length) return null;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {badges.map((b, i) => (
        <span key={i} className={`whitespace-nowrap rounded-full px-1.5 py-px text-[10px] ${TONE[b.kind]}`}>{badgeText(t, b)}</span>
      ))}
    </span>
  );
}
