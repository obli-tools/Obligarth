import i18n from 'i18next';
import type { AppConfigIssue } from '@obligarth/shared';

// The texts shared by the views of the AppConfig editor (P0-7 §6).

/** The text of a localized AppConfig label in the console's language, falling back on English. */
export function localText(m: Record<string, string> | undefined): string | null {
  if (!m) return null;
  const lang = i18n.language?.split('-')[0] ?? 'en';
  return m[lang] ?? m.en ?? Object.values(m)[0] ?? null;
}

const ISSUE_FALLBACK: Record<string, string> = {
  required: 'Required', type: 'Wrong type', min: 'Below the minimum', max: 'Above the maximum',
  pattern: 'Does not match the expected format', values: 'Not one of the admitted values', unknown_key: 'Not in the specification',
};

/** The translated text of an issue code (apps.configEditor.issue.*). */
export function issueText(t: (k: string) => string, i: AppConfigIssue): string {
  return t(`apps.configEditor.issue.${i.code}`) || ISSUE_FALLBACK[i.code] || i.code;
}
