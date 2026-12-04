import { randomUUID } from 'node:crypto';
import {
  POLICY_INSTANCE_RE, POLICY_MAX_ITEMS, RAW_PROFILE_TYPE, isSecretRef, keysFor, subkeyNamed, typedValueKind,
  type AppleItem, type JsonValue, type PayloadRefSpec, type PolicyContentV1, type SchemaKey,
} from '@obligarth/shared';
import type { AppleCatalogView } from '../apple/catalog';
import { validatePolicyContent } from './validate';

// =============================================================================
// Conversion of an imported profile (raw.profile item, CFG-06) into typed items
// (lot P0-2, tranche T9; D-P02-15). A payload of the profile becomes a typed
// item when:
//   - its PayloadType is a payload type of the catalog and offered;
//   - its values, without the keys of the envelope (PayloadType,
//     PayloadVersion, PayloadIdentifier, PayloadUUID, PayloadDisplayName,
//     PayloadDescription, PayloadOrganization), pass the validation of the
//     type (an unknown key is never dropped: the validation refuses it, so the
//     payload stays raw);
//   - its instance is known (the instance key of the type, or item.instance
//     derived from PayloadDisplayName);
//   - each secret it holds (moved to the vault at the import, purpose
//     policy.raw_secret) is at a secret key of the type, of a compatible kind
//     (text for a string key, data for a data key);
//   - each value naming the PayloadUUID of another payload of the profile is at
//     a key of the overlay's payloadRefs: it becomes {"$payloadRef": <id of the
//     new item>}. Two payloads linked this way are converted together or kept
//     together (a raw profile keeps its own UUIDs, a typed item derives its own).
// Whatever does not convert stays in the raw profile, with its reason. Pure: the
// caller reads the secrets (their kinds are passed in), re-stores them under
// the purpose of their key and replaces the placeholders ({"$secret": <id of
// the raw secret>}) this module leaves at their sites.
// =============================================================================

/** The keys of the envelope of a payload, never values of a typed item (the rendering writes its own). */
export const PAYLOAD_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'PayloadType', 'PayloadVersion', 'PayloadIdentifier', 'PayloadUUID', 'PayloadDisplayName', 'PayloadDescription', 'PayloadOrganization',
]);

/** Why a payload stays raw (beyond the codes of the validation, PolicyValidationCode, which are reasons too). */
export const RAW_CONVERT_REASONS = [
  'unknown_type', 'not_a_payload', 'type_disabled', 'instance_undetermined', 'secret_not_declared', 'secret_incompatible',
  'payload_ref_undeclared', 'linked_payload_kept', 'too_many_items', 'invalid_payload',
] as const;

/** The kind of the typed value of a raw secret: text, data (base64), or anything else (never converted). */
export type RawSecretKind = 'string' | 'data' | 'other';

export interface RawConvertOptions {
  /** The policy's uuid (identifiers of the artifacts checked by the trial validation). */
  policyUuid?: string;
  /** The other items of the version (duplicates, references, number of items): the trial validation sees them. */
  otherItems?: AppleItem[];
  /** The kind of each raw secret the payloads refer to; absent: every secret taken as compatible with its key. */
  secretKinds?: ReadonlyMap<string, RawSecretKind>;
  /** The id of each new item (tests); default: UUID v4. */
  newId?: () => string;
}

/** A secret of a converted item: where its placeholder is, the raw secret it comes from, the purpose of its key. */
export interface RawConvertSecretSite { itemId: string; path: Array<string | number>; rawSecretId: string; purpose: string }

export interface RawConvertResult {
  /** The typed items, in the order of the payloads. */
  items: AppleItem[];
  /** The payloads that stay in the raw profile, as they were. */
  remaining: Array<Record<string, JsonValue>>;
  /** Each payload converted: its index in the profile, its type, the id of its item. */
  converted: Array<{ index: number; type: string; itemId: string }>;
  /** Each payload kept, with its reason. */
  skipped: Array<{ index: number; type: string; reason: string }>;
  /** The secrets of the converted items (placeholders to replace). */
  secrets: RawConvertSecretSite[];
}

const isObject = (v: unknown): v is Record<string, JsonValue> =>
  !!v && typeof v === 'object' && !Array.isArray(v) && typedValueKind(v) === null;

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

/** An instance named from the display name of a payload: letters without their accents, digits, '.', '_', ' ', '-'. */
export function instanceFromDisplayName(name: unknown): string | null {
  if (typeof name !== 'string') return null;
  const text = name.normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^A-Za-z0-9._ -]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 64).trim();
  return POLICY_INSTANCE_RE.test(text) ? text : null;
}

interface Prepared {
  index: number;
  type: string;
  reason: string | null;
  item: AppleItem | null;
  secrets: Array<Omit<RawConvertSecretSite, 'itemId'>>;
  /** The payloads (indexes) this one refers to, by their PayloadUUID. */
  links: Set<number>;
  /** The values naming another payload at a key of payloadRefs: markers once every new id is known. */
  replacements: Array<{ path: Array<string | number>; target: number }>;
}

function setAt(root: Record<string, JsonValue>, path: Array<string | number>, value: JsonValue): void {
  let node: unknown = root;
  for (let i = 0; i < path.length - 1; i++) node = (node as Record<string | number, unknown>)[path[i]];
  (node as Record<string | number, unknown>)[path[path.length - 1]] = value;
}

function refSpecAt(refs: Record<string, PayloadRefSpec> | undefined, name: string): PayloadRefSpec | undefined {
  return refs && Object.prototype.hasOwnProperty.call(refs, name) ? refs[name] : undefined;
}

/** The type of the catalog a PayloadType names (exact, else whatever its case). */
function catalogTypeOf(catalog: AppleCatalogView, payloadType: string): string | null {
  if (catalog.entry(payloadType)) return payloadType;
  const lower = payloadType.toLowerCase();
  return catalog.types().find((t) => t.toLowerCase() === lower) ?? null;
}

function prepare(catalog: AppleCatalogView, payloads: Array<Record<string, JsonValue>>, index: number,
  uuids: ReadonlyMap<string, number>, opts: RawConvertOptions, newId: () => string): Prepared {
  const p = payloads[index];
  const rawType = isObject(p) && typeof p.PayloadType === 'string' ? p.PayloadType : '';
  const out: Prepared = { index, type: rawType, reason: null, item: null, secrets: [], links: new Set(), replacements: [] };
  const fail = (reason: string): Prepared => { out.reason = reason; return out; };
  if (!isObject(p) || !rawType) return fail('invalid_payload');
  // The links come first: a payload kept for any reason still keeps the payloads it names with it.
  const values: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(p)) if (!PAYLOAD_ENVELOPE_KEYS.has(k)) values[k] = clone(v);
  const linkScan = (v: JsonValue): void => {
    if (typeof v === 'string') {
      const j = uuids.get(v.toLowerCase());
      if (j !== undefined && j !== index) out.links.add(j);
    } else if (Array.isArray(v)) v.forEach(linkScan);
    else if (isObject(v)) Object.values(v).forEach(linkScan);
  };
  linkScan(values);

  const type = rawType === RAW_PROFILE_TYPE ? null : catalogTypeOf(catalog, rawType);
  const entry = type ? catalog.entry(type) : undefined;
  if (!type || !entry) return fail('unknown_type');
  out.type = type;
  if (entry.family !== 'profile_payload') return fail('not_a_payload');
  if (!catalog.enabled(type)) return fail('type_disabled');
  const d = catalog.descriptor(type)!;
  const id = newId();
  const item: AppleItem = { id, type, values };
  if (d.merge === 'collection') {
    if (d.instanceKey) {
      const v = values[d.instanceKey];
      if (typeof v !== 'string' || v.trim() === '') return fail('instance_undetermined');
    } else {
      const instance = instanceFromDisplayName(p.PayloadDisplayName);
      if (!instance) return fail('instance_undetermined');
      item.instance = instance;
    }
  }

  // The secrets and the references, along the schema (the paths the validation reads: dictionary keys, array elements
  // by their subkey's name).
  const refs = catalog.overlay(type).payloadRefs;
  const replacements = out.replacements;
  let reason: string | null = null;
  const visit = (v: JsonValue, key: SchemaKey | undefined, path: Array<string | number>, schemaPath: string[], arrayOf: string | null): void => {
    if (reason) return;
    if (isSecretRef(v)) {
      const purpose = catalog.secretPurpose(type, schemaPath.join('.'));
      if (!purpose) { reason = 'secret_not_declared'; return; }
      const kind = opts.secretKinds ? opts.secretKinds.get(v.$secret) ?? 'other' : (key?.type === 'data' ? 'data' : 'string');
      if (!((key?.type === 'data' && kind === 'data') || (key?.type === 'string' && kind === 'string'))) { reason = 'secret_incompatible'; return; }
      out.secrets.push({ path: [...path], rawSecretId: v.$secret, purpose });
      return;
    }
    if (typeof v === 'string') {
      const j = uuids.get(v.toLowerCase());
      if (j === undefined) return;
      const spec = refSpecAt(refs, schemaPath.join('.')) ?? (arrayOf !== null && refSpecAt(refs, arrayOf)?.many ? refSpecAt(refs, arrayOf) : undefined);
      if (!spec || j === index) { reason = 'payload_ref_undeclared'; return; }
      replacements.push({ path: [...path], target: j });
      return;
    }
    if (Array.isArray(v)) {
      const element = key?.type === 'array' ? key.subkeys?.[0] : undefined;
      v.forEach((e, i) => visit(e, element, [...path, i], [...schemaPath, element?.name ?? ''], schemaPath.join('.')));
      return;
    }
    if (isObject(v)) {
      const subkeys = key === undefined ? undefined : key.type === 'dictionary' ? key.subkeys : undefined;
      for (const [k, e] of Object.entries(v)) visit(e, subkeyNamed(subkeys, k), [...path, k], [...schemaPath, k], null);
    }
  };
  const top = keysFor(entry, values);
  for (const [k, e] of Object.entries(values)) visit(e, subkeyNamed(top, k), [k], [k], null);
  if (reason) return fail(reason);
  out.item = item;
  return out;
}

/**
 * Converts the payloads of a raw.profile item into typed items (see the header). `item`: the stored item (its
 * payloads with their secret references). Never throws on a payload: what cannot be converted stays raw.
 */
export function convertRawItem(item: Pick<AppleItem, 'id' | 'type' | 'values'>, catalog: AppleCatalogView, opts: RawConvertOptions = {}): RawConvertResult {
  const payloads = Array.isArray(item.values?.payloads) ? item.values!.payloads as Array<Record<string, JsonValue>> : [];
  const newId = opts.newId ?? (() => randomUUID());
  // The PayloadUUID of each payload (lower case): a value naming one of them is an internal reference.
  const uuids = new Map<string, number>();
  payloads.forEach((p, i) => {
    if (isObject(p) && typeof p.PayloadUUID === 'string' && p.PayloadUUID !== '') uuids.set(p.PayloadUUID.toLowerCase(), i);
  });
  const prepared = payloads.map((_, i) => prepare(catalog, payloads, i, uuids, opts, newId));
  const others = (opts.otherItems ?? []).filter((o) => o.id !== item.id);
  // The item cap, bounded by the final count: when every payload converts the raw profile is dropped (its slot is
  // free), otherwise it stays and keeps one slot.
  const fullCap = Math.max(0, POLICY_MAX_ITEMS - others.length);
  const partialCap = Math.max(0, fullCap - 1);
  const capFor = (n: number): number => (n === payloads.length ? fullCap : partialCap);
  const backLinks = new Map<number, Set<number>>();
  for (const p of prepared) for (const j of p.links) (backLinks.get(j) ?? backLinks.set(j, new Set()).get(j)!).add(p.index);

  const candidates = (): Prepared[] => prepared.filter((p) => p.reason === null);
  const markers = (p: Prepared): AppleItem => {
    const values = clone(p.item!.values ?? {});
    for (const r of p.replacements) {
      setAt(values, r.path, { $payloadRef: prepared[r.target].item!.id });
    }
    return { ...p.item!, values };
  };
  for (let round = 0; round <= payloads.length + 1; round++) {
    // A payload linked (either way) to one that stays raw stays raw too.
    let changed = true;
    while (changed) {
      changed = false;
      for (const p of candidates()) {
        const linked = [...p.links, ...(backLinks.get(p.index) ?? [])];
        if (linked.some((j) => prepared[j].reason !== null)) { p.reason = 'linked_payload_kept'; changed = true; }
      }
    }
    const list = candidates();
    if (list.length > capFor(list.length)) {
      for (const p of list.slice(partialCap)) p.reason = 'too_many_items';
      continue;
    }
    if (list.length === 0) break;
    // The trial: the other items of the version, then the candidates (a duplicate is reported on the candidate).
    const trialItems = list.map(markers);
    const trial: PolicyContentV1 = { format: 1, sections: { apple: { items: [...others, ...trialItems] } } };
    const v = validatePolicyContent(trial, {
      catalog, policyUuid: opts.policyUuid ?? '00000000-0000-0000-0000-000000000000', allowSecretValues: false, allowRawProfiles: true,
    });
    const byItem = new Map<string, string>();
    for (const issue of v.issues) if (issue.itemId && !byItem.has(issue.itemId)) byItem.set(issue.itemId, issue.code);
    let failed = false;
    for (const p of list) {
      const code = byItem.get(p.item!.id.toLowerCase());
      if (code) { p.reason = code; failed = true; }
    }
    if (!failed) break;
  }

  const result: RawConvertResult = { items: [], remaining: [], converted: [], skipped: [], secrets: [] };
  for (const p of prepared) {
    if (p.reason === null && p.item) {
      const typed = markers(p);
      result.items.push(typed);
      result.converted.push({ index: p.index, type: p.type, itemId: typed.id });
      for (const s of p.secrets) result.secrets.push({ ...s, itemId: typed.id });
    } else {
      result.remaining.push(payloads[p.index]);
      result.skipped.push({ index: p.index, type: p.type, reason: p.reason ?? 'invalid_payload' });
    }
  }
  return result;
}

/** The text a converted secret is stored as (render.ts): a string key, the text; a data key, the base64 of the bytes.
 *  The typed value of a raw secret (its JSON in the vault) is decoded accordingly; null when it is neither. */
export function rawSecretText(json: string): { kind: RawSecretKind; text: string | null } {
  let typed: unknown;
  try { typed = JSON.parse(json); } catch { return { kind: 'other', text: null }; }
  if (typeof typed === 'string') return { kind: 'string', text: typed };
  if (typedValueKind(typed) === 'data' && typeof (typed as { $data?: unknown }).$data === 'string') {
    return { kind: 'data', text: (typed as { $data: string }).$data };
  }
  return { kind: 'other', text: null };
}
