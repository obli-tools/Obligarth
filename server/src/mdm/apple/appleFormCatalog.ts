import {
  APPLE_OSES, RAW_PROFILE_TYPE,
  type AppleFormTypeDetail, type AppleFormTypeSummary, type AppleGreyReason, type AppleOs, type AppleSchemaCatalog, type SchemaEntry,
  type SchemaKey,
} from '@obligarth/shared';
import { appleCatalog, type AppleCatalogView } from './catalog';
import { formHints, groupOf, networkCriticalOf, presetsOf } from './formOverlay';

// =============================================================================
// The catalog the Apple policy editor generates its forms from (lot P0-2
// §4.4), as androidFormCatalog() does for Android: pure, computed once.
//   - the summary (GET /api/mdm/schema/apple?summary=1): every type of the
//     catalog but the raw profile, without keys (the picker of the editor,
//     under 200 KB), each with its group, offered or greyed with the reason;
//   - the detail of a type (GET /api/mdm/schema/apple/:type/form): its schema,
//     how it resolves, Apple's help, the display hints, the presets, the
//     references between payloads and the keys holding secrets (their purpose
//     only: never a value). The help is its own module, loaded on the first
//     detail asked for (never by the resolver).
// =============================================================================

export interface AppleFormSummary {
  release: AppleSchemaCatalog['release'];
  types: AppleFormTypeSummary[];
}

/** Does a list of keys hold a key referencing an asset (at any depth)? */
function hasAssetReference(keys: readonly SchemaKey[] | undefined, depth = 0): boolean {
  if (!keys || depth > 32) return false;
  return keys.some((k) => k.assetReference === true || hasAssetReference(k.subkeys, depth + 1));
}

/** The Apple OSes supporting a type, with the version that introduced it. */
function osOf(entry: SchemaEntry): Partial<Record<AppleOs, string>> {
  const out: Partial<Record<AppleOs, string>> = {};
  for (const os of APPLE_OSES) {
    const s = entry.os[os];
    if (s && s.introduced !== 'n/a') out[os] = s.introduced;
  }
  return out;
}

/** Why a type is greyed; undefined when it is offered. In this order: disabled by the overlay, macOS only (D43,
 *  P0-6), a declaration that would need an asset or a secret (P0-3) or an asset itself, not qualified yet. */
export function greyReasonOf(catalog: AppleCatalogView, type: string): AppleGreyReason | undefined {
  if (catalog.enabled(type)) return undefined;
  const entry = catalog.entry(type);
  const overlay = catalog.overlay(type);
  if (overlay.disabled) return 'disabled';
  if (entry) {
    const oses = Object.keys(osOf(entry));
    if (oses.length === 1 && oses[0] === 'macOS') return 'macos_pending';
    if (entry.family === 'declaration' && (entry.declarationClass === 'asset' || hasAssetReference(entry.keys)
      || (entry.variants ?? []).some((v) => hasAssetReference(v.keys)) || Object.keys(overlay.secretKeys ?? {}).length > 0)) {
      return 'requires_asset';
    }
  }
  return 'not_qualified';
}

function summaryOf(catalog: AppleCatalogView, entry: SchemaEntry): AppleFormTypeSummary {
  const enabled = catalog.enabled(entry.type);
  const grey = greyReasonOf(catalog, entry.type);
  return {
    type: entry.type, family: entry.family, title: entry.title, os: osOf(entry), enabled, group: groupOf(entry.type),
    ...(grey ? { greyReason: grey } : {}),
    ...(entry.multiple !== undefined ? { multiple: entry.multiple } : {}),
    ...(entry.apply !== undefined ? { apply: entry.apply } : {}),
    presets: presetsOf(entry.type).length,
    ...(networkCriticalOf(entry.type) ? { networkCritical: true } : {}),
  };
}

let summary: AppleFormSummary | null = null;

/** The summary of the catalog (types without keys), computed once. */
export function appleFormSummary(): AppleFormSummary {
  if (summary) return summary;
  const catalog = appleCatalog();
  const types: AppleFormTypeSummary[] = [];
  for (const type of catalog.types()) {
    if (type === RAW_PROFILE_TYPE) continue;
    const entry = catalog.entry(type);
    if (entry) types.push(summaryOf(catalog, entry));
  }
  summary = { release: catalog.release, types };
  return summary;
}

type HelpTable = Record<string, Record<string, string>>;
let help: Promise<HelpTable> | null = null;

/** Apple's help texts (their own module, loaded on the first call, then kept). */
function helpTable(): Promise<HelpTable> {
  if (!help) {
    help = import('./schema/appleCatalogHelp.generated').then((m) => m.APPLE_CATALOG_HELP as HelpTable);
    help.catch(() => { help = null; });   // a failed load is tried again by the next call
  }
  return help;
}

const own = <T>(table: Record<string, T>, key: string): T | undefined =>
  Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined;

/** The help of a type: its own ('' and the paths of its keys), then each variant's under '(<id>)' and '(<id>).<path>'. */
function helpOf(table: HelpTable, entry: SchemaEntry): Record<string, string> {
  const out: Record<string, string> = { ...(own(table, entry.type) ?? {}) };
  for (const v of entry.variants ?? []) {
    const vh = own(table, `${entry.type}(${v.id})`) ?? {};
    for (const [path, text] of Object.entries(vh)) out[path ? `(${v.id}).${path}` : `(${v.id})`] = text;
  }
  return out;
}

const details = new Map<string, AppleFormTypeDetail>();

/** The form of a type; null when the type is unknown (or the raw profile, which has no form). */
export async function appleFormDetail(type: string): Promise<AppleFormTypeDetail | null> {
  const cached = details.get(type);
  if (cached) return cached;
  const catalog = appleCatalog();
  if (type === RAW_PROFILE_TYPE) return null;
  const entry = catalog.entry(type);
  const descriptor = catalog.descriptor(type);
  if (!entry || !descriptor) return null;
  const overlay = catalog.overlay(type);
  const table = await helpTable();
  const grey = greyReasonOf(catalog, type);
  const detail: AppleFormTypeDetail = {
    entry, descriptor, help: helpOf(table, entry), ui: formHints(type, entry, overlay), presets: presetsOf(type),
    payloadRefs: { ...(overlay.payloadRefs ?? {}) }, secretKeys: { ...(overlay.secretKeys ?? {}) },
    forbiddenOwnerships: [...(overlay.forbiddenOwnerships ?? [])], enabled: catalog.enabled(type),
    ...(grey ? { greyReason: grey } : {}),
    ...(networkCriticalOf(type) ? { networkCritical: true } : {}),
  };
  details.set(type, detail);
  return detail;
}
