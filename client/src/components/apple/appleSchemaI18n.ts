import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import i18n from '@/i18n';

// =============================================================================
// The titles of the keys of the Apple schema in the console's language (lot
// P0-2 §6, D-P02-3): the namespace 'appleSchema', translated by hand in French
// for the offered types, loaded on demand (a dynamic import: a chunk of its
// own, never in the main bundle). Flat keys '<type>|<dotted path>' ('<type>|'
// for the type itself), read with no key separator: the names of the types
// hold dots. Any other language, or a key not translated, falls back on the
// English title of the schema: never a raw key.
// =============================================================================

export const APPLE_SCHEMA_NS = 'appleSchema';

/** The languages with a bundle of their own (the others read the schema's English). */
const LOADERS: Record<string, () => Promise<{ default: Record<string, string> }>> = {
  fr: () => import('@/i18n/locales/fr/appleSchema.json'),
};

const loading = new Map<string, Promise<boolean>>();

/** The base language of the console ('fr' for 'fr-FR'). */
const baseOf = (lng: string | undefined): string => (lng ?? 'en').split('-')[0];

/** Loads the bundle of a language once (true when the language has one and it is loaded). */
export function loadAppleSchemaBundle(lng: string | undefined): Promise<boolean> {
  const base = baseOf(lng);
  const loader = Object.prototype.hasOwnProperty.call(LOADERS, base) ? LOADERS[base] : undefined;
  if (!loader) return Promise.resolve(false);
  if (i18n.hasResourceBundle(base, APPLE_SCHEMA_NS)) return Promise.resolve(true);
  let p = loading.get(base);
  if (!p) {
    p = loader().then((m) => {
      i18n.addResourceBundle(base, APPLE_SCHEMA_NS, m.default, true, true);
      return true;
    });
    p.catch(() => { loading.delete(base); });
    loading.set(base, p);
  }
  return p.catch(() => false);
}

/** The title of a key ('' path: the type) in the console's language, else `fallback` (the schema's English title). */
export function schemaTitle(type: string, path: string, fallback: string): string {
  const v: unknown = i18n.getResource(baseOf(i18n.resolvedLanguage ?? i18n.language), APPLE_SCHEMA_NS, `${type}|${path}`, { keySeparator: false });
  return typeof v === 'string' && v.trim() !== '' ? v : fallback;
}

/** Loads the bundle of the console's language and re-renders once it is there (a counter to put in a memo's deps). */
export function useAppleSchemaI18n(): number {
  const { i18n: inst } = useTranslation();
  const lng = inst.resolvedLanguage ?? inst.language;
  const [ready, setReady] = useState(0);
  useEffect(() => {
    let alive = true;
    void loadAppleSchemaBundle(lng).then((loaded) => { if (alive && loaded) setReady((n) => n + 1); });
    return () => { alive = false; };
  }, [lng]);
  return ready;
}
