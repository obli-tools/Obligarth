import {
  POLICY_CONTENT_FORMAT, POLICY_MAX_CONTENT_BYTES, POLICY_MAX_ITEMS, POLICY_MAX_SECRET_VALUE_LENGTH, POLICY_VALIDATION_CODES, RAW_PROFILE_TYPE,
  SETTING_KEY_MAX, artifactOf, base64Bytes, identifierFits, isSecretRef, isSecretValue, keysFor, looksLikeSecretMarker, settingKeysOf, subkeyNamed,
  CREDENTIAL_ITEM_TYPE, PAYLOAD_REF_MARKER, isPayloadRef, pickVariant, typedValueKind, variablesInString,
  type AppleItem, type JsonValue, type PolicyContentV1, type PolicyValidationCode, type PolicyValidationIssue,
  type PayloadRefSpec, type PolicyVersionSummary, type SchemaEntry, type SchemaFamily, type SchemaKey,
} from '@obligarth/shared';
import { canonicalJson } from '../../audit/canonical';
import type { AppleCatalogView } from '../apple/catalog';
import { androidContributions } from '../android/contributions';
import { validateAndroidSection, type AndroidValidationOptions } from '../android/validate';
import { legacyAgentContributions } from '../legacyAgent/contributions';
import {
  LEGACY_AGENT_SECTION_ITEM, legacyAgentNodeAt, validateLegacyAgentSection, type LegacyAgentPackageRef, type LegacyAgentStoreRef, type LegacyAgentValidationOptions,
} from '../legacyAgent/validate';

// =============================================================================
// Validation of the content of a policy version (docs: modele-donnees-mdm
// §7.2, codes of §10.8), at every write of a draft and at the submission:
//   - format 1; 200 items per section at most; 512 KiB serialised at most;
//     unique item ids;
//   - a type of the catalog offered at the MVP (the raw profile only from its
//     import route, or kept as the draft already holds it), values conforming
//     to its schema (types, enumerations, bounds, number of elements of an
//     array, required keys; the keys of the variant the values match), unknown
//     keys refused;
//   - a tombstone only on a collection or atomic type, never with values;
//     two items never produce the same setting key; an artifact identifier
//     too long is refused here, never at the compilation;
//   - variables of the closed list only, in string values, never in the name
//     of a key;
//   - a secret key of the overlay holds a reference {"$secret": "<uuid>"} (or,
//     when a draft is saved, a value {"$secretValue": "…"} the server moves to
//     the vault before any storage) and nothing else; a reference elsewhere is
//     refused; a declaration carries neither a secret nor an asset (MVP);
//   - a reference to another item of the version ({"$payloadRef": "<item id>"};
//     lot P0-2, tranche T8) only at a key of the overlay's payloadRefs (an
//     array of them when the key takes many), to an item of the same version,
//     not a tombstone, of a type the key accepts; such a key still takes the
//     UUID typed in as text it took before (a payload installed otherwise).
// Pure: the existence of the referenced secrets is checked by the caller,
// which receives where they are.
// =============================================================================

export interface ValidateOptions {
  catalog: AppleCatalogView;
  /** The policy's uuid (identifier of a raw profile's artifact). */
  policyUuid: string;
  /** Saving a draft: {"$secretValue"} accepted at a secret key (the caller replaces it). */
  allowSecretValues: boolean;
  /** The import route of raw profiles (CFG-06), a stored content checked again: raw.profile accepted. */
  allowRawProfiles?: boolean;
  /** Saving a draft: the raw profiles it already holds (item id → rawProfileFingerprint of the stored item) are
   *  accepted as they are, never changed nor added by the editor. */
  keptRawProfiles?: ReadonlyMap<string, string>;
  /** The items of the policy's published version (item id → itemFingerprint): an item sent back unchanged keeps the
   *  bounds it was published under. The element-count bounds of an array (repetition, from the catalog v2) are not
   *  applied to it, so a version published before them is not refused for an item nobody touched. */
  keptItems?: ReadonlyMap<string, string>;
  /** The Android section (lot AN-A2): the tenant's guards (domain of its enterprise, floor of
   *  maximumFailedPasswordsForWipe); absent: no domain bound, the default floor. */
  android?: AndroidValidationOptions;
  /** The section of the bridge agent (lot PONT-POL): the floor of its wipe threshold; absent: the Android default floor. */
  legacyAgent?: LegacyAgentValidationOptions;
  /** The credential templates of the tenant (lot P0-3, T4; id lower case → state and platforms), loaded by the caller
   *  (credentialTemplateFactsFor). Absent: the credential.identity items are not checked against them (the trial of a
   *  raw profile's conversion: the submission checks them again). */
  credentialTemplates?: ReadonlyMap<string, CredentialTemplateFact>;
}

/** What the validation reads of a credential template. */
export interface CredentialTemplateFact { state: string; platforms: readonly string[] }

const TEMPLATE_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The issue of a credential.identity item against the tenant's templates (null: none): the template exists, is
 *  active, and serves the Apple platform. */
export function credentialItemIssue(values: Record<string, unknown> | undefined, templates: ReadonlyMap<string, CredentialTemplateFact>):
  'credential_unknown' | 'credential_platform' | null {
  const id = values?.templateId;
  if (typeof id !== 'string' || !TEMPLATE_ID_RE.test(id)) return 'credential_unknown';
  const t = templates.get(id.toLowerCase());
  if (!t || t.state !== 'active') return 'credential_unknown';
  return t.platforms.includes('apple') ? null : 'credential_platform';
}

/** What identifies a stored raw profile item: the canonical JSON of the item (its note apart). */
export function rawProfileFingerprint(item: Pick<AppleItem, 'id' | 'type' | 'values'>): string {
  return canonicalJson({ id: item.id, type: item.type, values: item.values ?? {} });
}

/** What identifies a stored item (any type): its id, type and values, its note apart. */
export const itemFingerprint = rawProfileFingerprint;

/** The items of a stored content, by item id (ValidateOptions.keptItems). */
export function itemFingerprintsOf(content: PolicyContentV1 | null | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const item of content?.sections?.apple?.items ?? []) {
    if (!item || typeof item.id !== 'string' || typeof item.type !== 'string') continue;
    try { out.set(item.id.toLowerCase(), itemFingerprint(item)); } catch { /* a value JSON cannot hold: never matched */ }
  }
  return out;
}

/** The raw profiles of a stored content, by item id (ValidateOptions.keptRawProfiles). */
export function rawProfilesOf(content: PolicyContentV1 | null | undefined): Map<string, string> {
  const out = new Map<string, string>();
  for (const item of content?.sections?.apple?.items ?? []) {
    if (item?.type === RAW_PROFILE_TYPE && typeof item.id === 'string') out.set(item.id.toLowerCase(), rawProfileFingerprint(item));
  }
  return out;
}

/** A secret typed in, to move to the vault: where it is, and the purpose of its key. */
export interface SecretValueSite { itemId: string; path: Array<string | number>; purpose: string }
/** A reference to a tenant secret, where it is, and the purpose its key gives a secret (the overlay's; the typed
 *  values of a raw profile: policy.raw_secret). The secret referred to must have been stored for that purpose: the
 *  rendering reads it accordingly (review of lot B5b, MDM-B5b-C8). */
export interface SecretRefSite { itemId: string; path: string; id: string; purpose: string }

/** The purpose of the secrets the import of a raw profile moves to the vault. */
export const RAW_SECRET_PURPOSE = 'policy.raw_secret';
/** Nesting of the payloads of a raw profile: with the six levels above them, a reference stays within the 32
 *  levels the garbage collection of the vault reads (findSecretRefs; review of lot B5b, MDM-B5b-C9). */
export const RAW_PROFILE_MAX_DEPTH = 24;

export interface ValidationOutcome {
  issues: PolicyValidationIssue[];
  /** The content, normalised (known properties only, in a stable order); null when its shape is invalid. */
  content: PolicyContentV1 | null;
  secretValues: SecretValueSite[];
  secretRefs: SecretRefSite[];
  summary: PolicyVersionSummary;
  /** The setting keys of the wipe-capable settings the Android section sets (android-amapi §22.4): impact preview
   *  (wipeRules) and publication at the restricted level. */
  androidWipeRules: string[];
  /** The same for the section of the bridge agent (agent:dpm.maxFailedPasswordsForWipe, lot PONT-POL §5.7). */
  legacyAgentWipeRules: string[];
  /** The store files the section of the bridge agent references (checked against the tenant's store by the caller). */
  legacyAgentStoreRefs: LegacyAgentStoreRef[];
  /** The packages of the required apps of the section (checked against the tenant's packages by the caller: missingPackages). */
  legacyAgentPackageRefs: LegacyAgentPackageRef[];
  /** The section of the bridge agent holds what belongs to its tenant only (B2: never shared nor assigned elsewhere). */
  legacyAgentTenantBound: boolean;
}

const ITEM_PROPS = new Set(['id', 'type', 'instance', 'remove', 'values', 'note']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_DEPTH = 32;
const MAX_ISSUES = 200;

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v) && typedValueKind(v) === null;

const pathText = (path: Array<string | number>): string => path.map(String).join('.');

/** Serialised size of a content, in bytes (the stored JSON). */
export function contentBytes(content: unknown): number {
  return Buffer.byteLength(JSON.stringify(content), 'utf8');
}

/** Is a value nested deeper than `max` levels (walked without recursion: nothing is serialised nor hashed before)? */
export function nestedDeeperThan(value: unknown, max: number): boolean {
  const stack: Array<{ v: unknown; depth: number }> = [{ v: value, depth: 0 }];
  while (stack.length) {
    const { v, depth } = stack.pop()!;
    if (v === null || typeof v !== 'object') continue;
    if (depth >= max) return true;
    for (const x of Array.isArray(v) ? v : Object.values(v as Record<string, unknown>)) {
      if (x !== null && typeof x === 'object') stack.push({ v: x, depth: depth + 1 });
    }
  }
  return false;
}

/** A variable is rendered in string values only: the name of a key that holds one is refused (S8). */
const templatedName = (name: string): boolean => name.includes('{{');

/** The markers of the typed values: a well-formed one is a value (typedValueKind), never a dictionary; seen as the
 *  key of a dictionary, it is a malformed typed value. */
const TYPED_MARKERS: ReadonlySet<string> = new Set(['$data', '$date', '$real', '$int', PAYLOAD_REF_MARKER]);

/** The code a dictionary key is refused with, null when it is an ordinary name. The marker of a reference is never
 *  the name of a key: where a reference is allowed, a well-formed one is a value (checkValue). */
function badKeyName(name: string): PolicyValidationCode | null {
  if (templatedName(name)) return 'unknown_variable';
  if (name === PAYLOAD_REF_MARKER) return 'payload_ref_not_allowed';
  if (TYPED_MARKERS.has(name)) return 'type_mismatch';
  return null;
}

/** Does a value look like a reference to an item (a dictionary holding the marker, well-formed or not)? */
const looksLikePayloadRef = (v: unknown): boolean =>
  !!v && typeof v === 'object' && !Array.isArray(v) && Object.prototype.hasOwnProperty.call(v, PAYLOAD_REF_MARKER);

/** A reference to an item of the version, where it is and what its key accepts (checked once every item is known). */
interface PayloadRefSite { itemId: string; path: string; ref: string; spec: PayloadRefSpec }

class Collector {
  readonly issues: PolicyValidationIssue[] = [];
  readonly secretValues: SecretValueSite[] = [];
  readonly secretRefs: SecretRefSite[] = [];
  readonly payloadRefs: PayloadRefSite[] = [];
  variables = 0;

  add(itemId: string | null, path: string, code: PolicyValidationCode): void {
    if (this.issues.length < MAX_ISSUES) this.issues.push({ itemId, path, code });
  }
}

interface ValueCtx {
  c: Collector;
  o: ValidateOptions;
  itemId: string;
  type: string;
  family: SchemaFamily;
  /** The item is the published one, unchanged (ValidateOptions.keptItems): the repetition bounds are not applied. */
  kept?: boolean;
}

function inRangeList(list: JsonValue[] | undefined, v: unknown): boolean {
  if (!list || list.length === 0) return true;
  return list.some((x) => x === v || (typeof x === 'number' && typeof v === 'number' && x === v));
}

function numericOf(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  const kind = typedValueKind(v);
  if (kind === 'real') return (v as { $real: number }).$real;
  if (kind === 'int') return Number((v as { $int: string }).$int);
  return null;
}

/** A value against its schema key (recursive). `path`: path in the item; `schemaPath`: the key names. */
function checkValue(x: ValueCtx, key: SchemaKey, value: unknown, path: Array<string | number>, schemaPath: string[], depth: number): void {
  const at = pathText(path);
  if (depth > MAX_DEPTH) { x.c.add(x.itemId, at, 'invalid_item'); return; }
  const purpose = x.o.catalog.secretPurpose(x.type, schemaPath.join('.'));
  if (purpose) {
    // A declaration never carries a secret at the MVP: assets come with step 3 of apple-edge.
    if (x.family === 'declaration') { x.c.add(x.itemId, at, 'secret_requires_asset'); return; }
    if (isSecretRef(value)) { x.c.secretRefs.push({ itemId: x.itemId, path: at, id: value.$secret, purpose }); return; }
    if (x.o.allowSecretValues && isSecretValue(value)) {
      if (value.$secretValue.length === 0 || value.$secretValue.length > POLICY_MAX_SECRET_VALUE_LENGTH) {
        x.c.add(x.itemId, at, 'out_of_range');
        return;
      }
      x.c.secretValues.push({ itemId: x.itemId, path: [...path], purpose });
      return;
    }
    x.c.add(x.itemId, at, 'secret_expected');
    return;
  }
  if (looksLikeSecretMarker(value)) { x.c.add(x.itemId, at, 'secret_not_allowed'); return; }
  // An asset reference of a declaration: only a reference to a credential.identity item where the overlay declares one
  // (lot P0-3, T9: the compilation names its DDM asset); any other value still needs an asset Obligarth does not serve.
  if (key.assetReference && x.family === 'declaration' && !(looksLikePayloadRef(value) && hasPayloadRefSpec(x, schemaPath))) {
    x.c.add(x.itemId, at, 'asset_not_supported');
    return;
  }
  if (checkPayloadRef(x, key, value, path, schemaPath, depth)) return;

  switch (key.type) {
    case 'string': {
      if (typeof value !== 'string') { x.c.add(x.itemId, at, 'type_mismatch'); return; }
      const vars = variablesInString(value);
      if (vars.unknown.length) { x.c.add(x.itemId, at, 'unknown_variable'); return; }
      if (vars.known.length) { x.c.variables++; return; }   // rendered per device: the list and the format apply then
      if (!inRangeList(key.rangelist, value)) { x.c.add(x.itemId, at, 'out_of_range'); return; }
      if (key.format) {
        let ok = true;
        try { ok = new RegExp(key.format).test(value); } catch { ok = true; }
        if (!ok) x.c.add(x.itemId, at, 'out_of_range');
      }
      return;
    }
    case 'integer':
    case 'real': {
      const n = numericOf(value);
      const okType = key.type === 'integer'
        ? (typeof value === 'number' && Number.isInteger(value)) || typedValueKind(value) === 'int'
        : n !== null;
      if (!okType || n === null) { x.c.add(x.itemId, at, 'type_mismatch'); return; }
      if ((key.range?.min !== undefined && n < key.range.min) || (key.range?.max !== undefined && n > key.range.max)
        || !inRangeList(key.rangelist, n)) {
        x.c.add(x.itemId, at, 'out_of_range');
      }
      return;
    }
    case 'boolean':
      if (typeof value !== 'boolean') x.c.add(x.itemId, at, 'type_mismatch');
      return;
    case 'date':
      if (typedValueKind(value) !== 'date') x.c.add(x.itemId, at, 'type_mismatch');
      return;
    case 'data': {
      if (typedValueKind(value) !== 'data') { x.c.add(x.itemId, at, 'type_mismatch'); return; }
      // The largest value of the key (the overlay: the icon of a Web Clip, 64 KiB), on the decoded bytes.
      const bounds = x.o.catalog.overlay(x.type).dataMaxBytes;
      const name = schemaPath.join('.');
      const max = bounds && Object.prototype.hasOwnProperty.call(bounds, name) ? bounds[name] : undefined;
      if (max !== undefined && base64Bytes((value as { $data: string }).$data) > max) x.c.add(x.itemId, at, 'out_of_range');
      return;
    }
    case 'array': {
      if (!Array.isArray(value)) { x.c.add(x.itemId, at, 'type_mismatch'); return; }
      const element = key.subkeys?.[0];
      // The number of elements: Apple writes its bounds on the element (repetition of the subkey), the array's own
      // when there is one.
      const rep = key.repetition ?? element?.repetition;
      if (rep && !x.kept && ((rep.min !== undefined && value.length < rep.min) || (rep.max !== undefined && value.length > rep.max))) {
        x.c.add(x.itemId, at, 'out_of_range');
        return;
      }
      if (!element) return;
      value.forEach((v, i) => checkValue(x, element, v, [...path, i], [...schemaPath, element.name], depth + 1));
      return;
    }
    case 'dictionary': {
      if (!isPlainObject(value)) { x.c.add(x.itemId, at, 'type_mismatch'); return; }
      checkDictionary(x, key.subkeys, value, path, schemaPath, depth + 1);
      return;
    }
    case 'any':
    default:
      checkNoSecretInside(x, value, path, depth + 1);
  }
}

/** Does the overlay of the item's type declare a reference at this key? */
function hasPayloadRefSpec(x: ValueCtx, schemaPath: string[]): boolean {
  const refs = x.o.catalog.overlay(x.type).payloadRefs;
  return !!refs && Object.prototype.hasOwnProperty.call(refs, schemaPath.join('.'));
}

/** A reference to another item (lot P0-2, tranche T8), before the type of the key: true when the value was handled.
 *  At a key of the overlay's payloadRefs, a marker (an array of markers, and of UUIDs typed in, when the key takes
 *  many) is recorded for the check against the items of the version; the UUID typed in as text is left to the
 *  schema. Anywhere else a marker is refused (payload_ref_not_allowed). */
function checkPayloadRef(x: ValueCtx, key: SchemaKey, value: unknown, path: Array<string | number>, schemaPath: string[], depth: number): boolean {
  const refs = x.o.catalog.overlay(x.type).payloadRefs;
  const name = schemaPath.join('.');
  const spec = refs && Object.prototype.hasOwnProperty.call(refs, name) ? refs[name] : undefined;
  const at = pathText(path);
  const record = (v: unknown, where: string): void => {
    if (isPayloadRef(v)) x.c.payloadRefs.push({ itemId: x.itemId, path: where, ref: v.$payloadRef.toLowerCase(), spec: spec! });
    else x.c.add(x.itemId, where, 'payload_ref_unknown');   // the marker without an item id
  };
  if (!spec) {
    if (!looksLikePayloadRef(value)) return false;
    x.c.add(x.itemId, at, 'payload_ref_not_allowed');
    return true;
  }
  if (!spec.many) {
    if (!looksLikePayloadRef(value)) return false;
    record(value, at);
    return true;
  }
  if (!Array.isArray(value) || !value.some(looksLikePayloadRef)) {
    if (!looksLikePayloadRef(value)) return false;
    x.c.add(x.itemId, at, 'type_mismatch');                 // one reference where the key takes an array of them
    return true;
  }
  const element = key.type === 'array' ? key.subkeys?.[0] : undefined;
  const rep = key.repetition ?? element?.repetition;
  if (rep && !x.kept && ((rep.min !== undefined && value.length < rep.min) || (rep.max !== undefined && value.length > rep.max))) {
    x.c.add(x.itemId, at, 'out_of_range');
    return true;
  }
  value.forEach((v, i) => {
    if (looksLikePayloadRef(v)) record(v, pathText([...path, i]));
    else if (element) checkValue(x, element, v, [...path, i], [...schemaPath, element.name], depth + 1);
  });
  return true;
}

/** The keys of a dictionary (or of an item's values) against their schema. */
function checkDictionary(x: ValueCtx, subkeys: SchemaKey[] | undefined, obj: Record<string, unknown>,
  path: Array<string | number>, schemaPath: string[], depth: number, opts: { required?: boolean } = {}): void {
  for (const [k, v] of Object.entries(obj)) {
    const refused = badKeyName(k);
    if (refused) { x.c.add(x.itemId, pathText([...path, k]), refused); continue; }
    const sub = subkeyNamed(subkeys, k);
    if (!sub) {
      if (subkeys && subkeys.length) x.c.add(x.itemId, pathText([...path, k]), 'unknown_key');
      else checkNoSecretInside(x, v, [...path, k], depth + 1);
      continue;
    }
    checkValue(x, sub, v, [...path, k], [...schemaPath, k], depth);
  }
  if (opts.required !== false) {
    for (const sub of subkeys ?? []) {
      if (sub.required && sub.name !== 'ANY' && !Object.prototype.hasOwnProperty.call(obj, sub.name)) {
        x.c.add(x.itemId, pathText([...path, sub.name]), 'required');
      }
    }
  }
}

/** The variants of a type (the Kerberos extension of the extensible single sign-on), beyond the keys of the variant
 *  the values match (checkDictionary):
 *  - values naming a variant by its first fixed value (ExtensionIdentifier) without all of its other fixed values are
 *    neither the variant nor the type's own: each fixed value missing or different is out_of_range;
 *  - values of the type's own keys whose enumerated discriminator (Type: Redirect) rules a variant out (it is
 *    Credential) never hold, in a dictionary the type leaves open (ExtensionData: any key), a key only that variant
 *    defines (a Kerberos key in a Redirect extension): unknown_key. A generic Credential extension keeps its free keys. */
function checkVariants(x: ValueCtx, entry: SchemaEntry, values: Record<string, unknown>): void {
  if (!entry.variants?.length) return;
  const matched = pickVariant(entry, values as Record<string, JsonValue>);
  const same = (a: unknown, b: unknown): boolean => a === b || JSON.stringify(a) === JSON.stringify(b);
  for (const v of entry.variants) {
    if (v === matched) continue;
    const pairs = Object.entries(v.when);
    if (!pairs.length) continue;
    const [firstKey, firstValue] = pairs[0];
    if (Object.prototype.hasOwnProperty.call(values, firstKey) && same(values[firstKey], firstValue)) {
      for (const [k, w] of pairs.slice(1)) if (!same(values[k], w)) x.c.add(x.itemId, `values.${k}`, 'out_of_range');
      continue;
    }
    if (matched) continue;
    const ruledOut = pairs.some(([k, w]) => {
      const base = entry.keys.find((b) => b.name === k);
      return !!base?.rangelist?.length && Object.prototype.hasOwnProperty.call(values, k) && !same(values[k], w);
    });
    if (!ruledOut) continue;
    for (const vk of v.keys) {
      const base = entry.keys.find((b) => b.name === vk.name);
      const open = base?.type === 'dictionary' && (base.subkeys ?? []).every((s) => s.name === 'ANY');
      const dict = values[vk.name];
      if (!open || vk.type !== 'dictionary' || !isPlainObject(dict)) continue;
      const own = new Set((vk.subkeys ?? []).map((s) => s.name));
      for (const k of Object.keys(dict)) if (own.has(k)) x.c.add(x.itemId, `values.${vk.name}.${k}`, 'unknown_key');
    }
  }
}

/** A value without a schema (type 'any', dictionary of unknown keys): no secret marker anywhere, no unknown
 *  variable, no variable in the name of a key, no number JSON cannot hold. */
function checkNoSecretInside(x: ValueCtx, value: unknown, path: Array<string | number>, depth: number): void {
  if (depth > MAX_DEPTH) { x.c.add(x.itemId, pathText(path), 'invalid_item'); return; }
  if (looksLikeSecretMarker(value)) { x.c.add(x.itemId, pathText(path), 'secret_not_allowed'); return; }
  if (looksLikePayloadRef(value)) { x.c.add(x.itemId, pathText(path), 'payload_ref_not_allowed'); return; }
  if (typeof value === 'string') {
    const vars = variablesInString(value);
    if (vars.unknown.length) x.c.add(x.itemId, pathText(path), 'unknown_variable');
    else if (vars.known.length) x.c.variables++;
  } else if (typeof value === 'number') {
    if (!Number.isFinite(value)) x.c.add(x.itemId, pathText(path), 'type_mismatch');
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => checkNoSecretInside(x, v, [...path, i], depth + 1));
  } else if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      const refused = badKeyName(k);
      if (refused) x.c.add(x.itemId, pathText([...path, k]), refused);
      else checkNoSecretInside(x, v, [...path, k], depth + 1);
    }
  }
}

/** A raw profile (server-produced by its import route): displayName, originalIdentifier, payloads; references to
 *  the vault allowed anywhere (the import moved the secrets there), never a value typed in. */
function checkRawProfile(x: ValueCtx, values: Record<string, unknown>): void {
  const allowed = new Set(['displayName', 'originalIdentifier', 'payloads']);
  for (const k of Object.keys(values)) if (!allowed.has(k)) x.c.add(x.itemId, `values.${k}`, 'unknown_key');
  if (typeof values.displayName !== 'string' || values.displayName.length > 200) x.c.add(x.itemId, 'values.displayName', 'type_mismatch');
  if (typeof values.originalIdentifier !== 'string' || values.originalIdentifier.length > 255) x.c.add(x.itemId, 'values.originalIdentifier', 'type_mismatch');
  if (!Array.isArray(values.payloads) || values.payloads.length === 0 || values.payloads.length > 50
    || !values.payloads.every((p) => isPlainObject(p) && typeof p.PayloadType === 'string')) {
    x.c.add(x.itemId, 'values.payloads', 'type_mismatch');
    return;
  }
  const walk = (v: unknown, path: Array<string | number>, depth: number): void => {
    if (depth > RAW_PROFILE_MAX_DEPTH) { x.c.add(x.itemId, pathText(path), 'invalid_item'); return; }
    if (isSecretRef(v)) { x.c.secretRefs.push({ itemId: x.itemId, path: pathText(path), id: v.$secret, purpose: RAW_SECRET_PURPOSE }); return; }
    if (looksLikeSecretMarker(v)) { x.c.add(x.itemId, pathText(path), 'secret_not_allowed'); return; }
    if (typeof v === 'string') {
      const vars = variablesInString(v);
      if (vars.unknown.length) x.c.add(x.itemId, pathText(path), 'unknown_variable');
      else if (vars.known.length) x.c.variables++;
    } else if (typeof v === 'number') {
      if (!Number.isFinite(v)) x.c.add(x.itemId, pathText(path), 'type_mismatch');
    } else if (Array.isArray(v)) v.forEach((e, i) => walk(e, [...path, i], depth + 1));
    else if (isPlainObject(v)) {
      for (const [k, e] of Object.entries(v)) {
        const refused = badKeyName(k);
        if (refused) x.c.add(x.itemId, pathText([...path, k]), refused);
        else walk(e, [...path, k], depth + 1);
      }
    }
  };
  walk(values.payloads, ['values', 'payloads'], 0);
}

/** Is this raw profile item the one the draft already holds (same id, type and values)? */
function keptRawProfile(o: ValidateOptions, item: AppleItem): boolean {
  const stored = o.keptRawProfiles?.get(item.id);
  if (stored === undefined || item.remove || item.instance !== undefined) return false;
  try {
    return rawProfileFingerprint(item) === stored;
  } catch {
    return false;   // a value JSON cannot hold: not what is stored
  }
}

/** Is this item the one the policy's published version holds (same id, type and values)? */
function keptItem(o: ValidateOptions, item: AppleItem): boolean {
  const stored = o.keptItems?.get(item.id);
  if (stored === undefined) return false;
  try {
    return itemFingerprint(item) === stored;
  } catch {
    return false;
  }
}

/** Validates (and normalises) the content of a version. */
export function validatePolicyContent(raw: unknown, o: ValidateOptions): ValidationOutcome {
  const c = new Collector();
  const summary: PolicyVersionSummary = { items: 0, removals: 0, types: {}, secretRefs: 0, variables: 0 };
  const done = (content: PolicyContentV1 | null): ValidationOutcome => {
    summary.secretRefs = c.secretRefs.length + c.secretValues.length;
    summary.variables = c.variables;
    return { issues: c.issues, content, secretValues: c.secretValues, secretRefs: c.secretRefs, summary, androidWipeRules,
      legacyAgentWipeRules: agent.wipeRules, legacyAgentStoreRefs: agent.storeRefs, legacyAgentPackageRefs: agent.packageRefs, legacyAgentTenantBound: agent.tenantBound };
  };
  let androidWipeRules: string[] = [];
  let agent: { wipeRules: string[]; storeRefs: LegacyAgentStoreRef[]; packageRefs: LegacyAgentPackageRef[]; tenantBound: boolean } =
    { wipeRules: [], storeRefs: [], packageRefs: [], tenantBound: false };
  if (!isPlainObject(raw)) { c.add(null, '', 'invalid_content'); return done(null); }
  // Before anything serialises or hashes the content: sections, items, values and their own nesting.
  if (nestedDeeperThan(raw, MAX_DEPTH + 8)) { c.add(null, '', 'invalid_content'); return done(null); }
  for (const k of Object.keys(raw)) if (k !== 'format' && k !== 'sections') c.add(null, k, 'invalid_content');
  if (raw.format !== POLICY_CONTENT_FORMAT) c.add(null, 'format', 'invalid_content');
  const sections = raw.sections;
  if (!isPlainObject(sections)) { c.add(null, 'sections', 'invalid_content'); return done(null); }
  for (const k of Object.keys(sections)) {
    // The apple section, the android section since the junction AN-A2 (android-amapi §9.2), the bridge agent's since
    // lot PONT-POL.
    if (k !== 'apple' && k !== 'android' && k !== 'legacyAgent') c.add(null, `sections.${k}`, 'invalid_content');
  }
  if (c.issues.length) return done(null);
  // A guard before anything heavy (the stored content is measured again once the secrets are replaced).
  if (contentBytes(raw) > 2 * POLICY_MAX_CONTENT_BYTES) { c.add(null, '', 'content_too_large'); return done(null); }

  const content: PolicyContentV1 = { format: 1, sections: {} };
  if (sections.android !== undefined) androidWipeRules = validateAndroid(c, sections.android, o, content, summary);
  if (sections.legacyAgent !== undefined) agent = validateLegacyAgent(c, sections.legacyAgent, o, content, summary);
  if (sections.apple === undefined) return done(c.issues.length ? null : content);
  const apple = sections.apple;
  if (!isPlainObject(apple) || Object.keys(apple).some((k) => k !== 'items') || !Array.isArray(apple.items)) {
    c.add(null, 'sections.apple', 'invalid_content');
    return done(null);
  }
  if (apple.items.length > POLICY_MAX_ITEMS) { c.add(null, 'sections.apple.items', 'too_many_items'); return done(null); }

  const items: AppleItem[] = [];
  const ids = new Set<string>();
  const settingKeys = new Map<string, string>();
  // The items of the version a reference may name: their type, and whether they are tombstones.
  const known = new Map<string, { type: string; remove: boolean }>();
  for (const [index, rawItem] of apple.items.entries()) {
    if (!isPlainObject(rawItem)) { c.add(null, `sections.apple.items.${index}`, 'invalid_item'); continue; }
    const itemId = typeof rawItem.id === 'string' && UUID_RE.test(rawItem.id) ? rawItem.id.toLowerCase() : null;
    if (!itemId) { c.add(null, `sections.apple.items.${index}.id`, 'invalid_item'); continue; }
    if (ids.has(itemId)) { c.add(itemId, 'id', 'duplicate_item_id'); continue; }
    ids.add(itemId);
    let bad = false;
    for (const k of Object.keys(rawItem)) if (!ITEM_PROPS.has(k)) { c.add(itemId, k, 'invalid_item'); bad = true; }
    const type = rawItem.type;
    if (typeof type !== 'string' || type.length === 0 || type.length > 128) { c.add(itemId, 'type', 'invalid_item'); continue; }
    if (rawItem.remove !== undefined && rawItem.remove !== true) { c.add(itemId, 'remove', 'invalid_item'); bad = true; }
    if (rawItem.values !== undefined && !isPlainObject(rawItem.values)) { c.add(itemId, 'values', 'invalid_item'); bad = true; }
    if (rawItem.remove === true && rawItem.values !== undefined) { c.add(itemId, 'values', 'invalid_item'); bad = true; }
    if (rawItem.instance !== undefined && typeof rawItem.instance !== 'string') { c.add(itemId, 'instance', 'invalid_instance'); bad = true; }
    if (rawItem.note !== undefined && (typeof rawItem.note !== 'string' || rawItem.note.length > 1000)) { c.add(itemId, 'note', 'invalid_item'); bad = true; }
    if (bad) continue;

    const isRaw = type === RAW_PROFILE_TYPE;
    const entry = o.catalog.entry(type);
    if (!entry) { c.add(itemId, 'type', 'unknown_type'); continue; }
    const d = o.catalog.descriptor(type)!;
    const item: AppleItem = { id: itemId, type };
    if (rawItem.instance !== undefined) item.instance = rawItem.instance as string;
    if (rawItem.remove === true) item.remove = true;
    if (rawItem.values !== undefined) item.values = rawItem.values as Record<string, JsonValue>;
    if (rawItem.note !== undefined) item.note = rawItem.note as string;
    known.set(itemId, { type, remove: item.remove === true });
    // A raw profile comes from its import route only; the editor sends back, unchanged, the ones the draft holds.
    if (isRaw ? !(o.allowRawProfiles || keptRawProfile(o, item)) : !o.catalog.enabled(type)) {
      c.add(itemId, 'type', 'type_disabled');
      continue;
    }

    const keys = settingKeysOf(item, d);
    if ('error' in keys) {
      c.add(itemId, keys.error === 'remove_not_allowed' ? 'remove'
        : d.instanceKey && !item.remove ? `values.${d.instanceKey}` : 'instance', keys.error);
      continue;
    }
    // The values against the schema (a tombstone has none).
    if (!item.remove) {
      const x: ValueCtx = { c, o, itemId, type, family: entry.family, kept: keptItem(o, item) };
      const values = (item.values ?? {}) as Record<string, unknown>;
      if (isRaw) checkRawProfile(x, values);
      // Keyed types resolve key by key: another policy may bring a required key, the compilation checks the result.
      // A type with variants (the Kerberos extension of the extensible single sign-on): the keys of the variant the
      // values match, else the type's (the inherited keys are already merged by the generator). A deprecated key is
      // never refused (a badge of the editor).
      else {
        checkDictionary(x, keysFor(entry, values as Record<string, JsonValue>), values, ['values'], [], 1, { required: d.merge !== 'keyed' });
        checkVariants(x, entry, values);
      }
      // A credential.identity item (lot P0-3, T4) names an active template of the tenant serving the Apple platform.
      if (type === CREDENTIAL_ITEM_TYPE && o.credentialTemplates) {
        const issue = credentialItemIssue(values, o.credentialTemplates);
        if (issue) c.add(itemId, 'values.templateId', issue);
      }
    }
    for (const part of keys.parts) {
      const at = part.key !== null ? `values.${part.key}` : 'type';
      const other = settingKeys.get(part.settingKey);
      if (other !== undefined) { c.add(itemId, at, 'duplicate_setting_key'); continue; }
      settingKeys.set(part.settingKey, itemId);
      const art = artifactOf(type, d, part.instance, { policyUuid: o.policyUuid, itemId });
      if (part.settingKey.length > SETTING_KEY_MAX || !identifierFits(art.channel, art.identifier)) {
        c.add(itemId, at, 'identifier_too_long');
      }
    }
    summary.items++;
    if (item.remove) summary.removals++;
    summary.types[type] = (summary.types[type] ?? 0) + 1;
    items.push(item);
  }
  // The references, once every item is known: an item of the same version (never another policy's), not a tombstone,
  // of a type the key accepts.
  for (const r of c.payloadRefs) {
    const target = known.get(r.ref);
    if (!target || target.remove) c.add(r.itemId, r.path, 'payload_ref_unknown');
    // A credential identity only where the key takes one (lot P0-3, T4: its own code, for the console).
    else if (!r.spec.accepts.includes(target.type)) c.add(r.itemId, r.path, target.type === CREDENTIAL_ITEM_TYPE ? 'credential_not_allowed' : 'payload_ref_type');
  }
  content.sections.apple = { items };
  return done(c.issues.length ? null : content);
}


// ── The Android section (lot AN-A2, android-amapi §9.2) ─────────────────────

/** The pseudo item of the Android section in the sites of the secrets and in the issues (one section, no item). */
export const ANDROID_SECTION_ITEM = 'android';

/** The tokens of a path of the Android validation ('fragment.openNetworkConfiguration.NetworkConfigurations[0].WiFi',
 *  'applications[com.example.app].managedConfiguration.key'): names, indexes and package names. */
export function androidPathTokens(path: string): Array<string | number> | null {
  const out: Array<string | number> = [];
  const re = /([^.[\]]+)|\[([^\]]*)\]|(\.)/gy;
  let m: RegExpExecArray | null;
  let last = 0;
  while ((m = re.exec(path)) !== null) {
    if (m[1] !== undefined) out.push(m[1]);
    else if (m[2] !== undefined) out.push(/^[0-9]{1,6}$/.test(m[2]) ? Number(m[2]) : `@${m[2]}`);
    last = re.lastIndex;
    if (last >= path.length) break;
  }
  return last === path.length && out.length > 0 ? out : null;
}

/** The parent and the key of the value at `path` in an Android section; null when the path names nothing. */
export function androidNodeAt(section: unknown, path: string): { parent: Record<string | number, unknown>; key: string | number } | null {
  const tokens = androidPathTokens(path);
  if (!tokens) return null;
  let node: unknown = section;
  let parent: Record<string | number, unknown> | null = null;
  let key: string | number | null = null;
  for (const t of tokens) {
    if (node === null || typeof node !== 'object') return null;
    parent = node as Record<string | number, unknown>;
    if (typeof t === 'string' && t.startsWith('@')) {
      // An app named by its package (applications[<package>]).
      if (!Array.isArray(node)) return null;
      const i = node.findIndex((a) => !!a && typeof a === 'object' && (a as Record<string, unknown>).packageName === t.slice(1));
      if (i < 0) return null;
      key = i;
    } else {
      key = t;
    }
    node = (parent as Record<string | number, unknown>)[key];
  }
  return parent && key !== null ? { parent, key } : null;
}

const ANDROID_CODES: ReadonlySet<string> = new Set(POLICY_VALIDATION_CODES);

/** Validates the Android section into the collector: issues (codes of the closed list), secrets with their purpose,
 *  the summary (one item per setting key). Returns the wipe-capable setting keys it sets. */
function validateAndroid(c: Collector, raw: unknown, o: ValidateOptions, content: PolicyContentV1, summary: PolicyVersionSummary): string[] {
  const r = validateAndroidSection(raw, o.android ?? {});
  for (const x of r.issues) {
    c.add(ANDROID_SECTION_ITEM, x.path, (ANDROID_CODES.has(x.code) ? x.code : 'invalid_content') as PolicyValidationCode);
  }
  if (r.issues.length) return r.wipeRules;
  for (const s of r.secrets) {
    const at = androidNodeAt(raw, s.path);
    const value = at ? at.parent[at.key] : undefined;
    if (s.kind === 'ref') {
      if (!at || !isSecretRef(value)) { c.add(ANDROID_SECTION_ITEM, s.path, 'secret_invalid'); continue; }
      c.secretRefs.push({ itemId: ANDROID_SECTION_ITEM, path: s.path, id: String(value.$secret).toLowerCase(), purpose: s.purpose });
    } else if (!o.allowSecretValues) {
      c.add(ANDROID_SECTION_ITEM, s.path, 'secret_expected');
    } else if (!at || !isSecretValue(value)) {
      c.add(ANDROID_SECTION_ITEM, s.path, 'secret_invalid');
    } else {
      c.secretValues.push({ itemId: ANDROID_SECTION_ITEM, path: androidPathTokens(s.path)!, purpose: s.purpose });
    }
  }
  const section = raw as NonNullable<PolicyContentV1['sections']['android']>;
  const keys = androidContributions(section);
  for (const k of keys) {
    summary.items++;
    c.variables += k.variables.length;
  }
  if (keys.length) summary.types.android = keys.length;
  content.sections.android = section;
  return r.wipeRules;
}

// ── The section of the bridge agent (lot PONT-POL §5.1) ────────────────────

/** Validates the section legacyAgent into the collector, as validateAndroid does: issues on the pseudo item
 *  'legacyAgent', secrets with their purpose (sites by tokens from the section), one summary item per setting key. */
function validateLegacyAgent(c: Collector, raw: unknown, o: ValidateOptions, content: PolicyContentV1, summary: PolicyVersionSummary):
  { wipeRules: string[]; storeRefs: LegacyAgentStoreRef[]; packageRefs: LegacyAgentPackageRef[]; tenantBound: boolean } {
  const r = validateLegacyAgentSection(raw, o.legacyAgent ?? { minFailedPasswordsForWipe: o.android?.minFailedPasswordsForWipe ?? 10 });
  const codes: ReadonlySet<string> = ANDROID_CODES;
  for (const x of r.issues) c.add(LEGACY_AGENT_SECTION_ITEM, x.path, (codes.has(x.code) ? x.code : 'invalid_content') as PolicyValidationCode);
  const out = { wipeRules: r.wipeRules, storeRefs: r.storeRefs, packageRefs: r.packageRefs, tenantBound: r.tenantBound };
  if (r.issues.length || !r.section) return out;
  for (const s of r.secrets) {
    if (s.kind === 'ref') c.secretRefs.push({ itemId: LEGACY_AGENT_SECTION_ITEM, path: s.path, id: s.id!, purpose: s.purpose });
    else if (!o.allowSecretValues) c.add(LEGACY_AGENT_SECTION_ITEM, s.path, 'secret_expected');
    else c.secretValues.push({ itemId: LEGACY_AGENT_SECTION_ITEM, path: s.tokens, purpose: s.purpose });
  }
  const keys = legacyAgentContributions(r.section);
  for (const k of keys) {
    summary.items++;
    c.variables += k.variables.length;
  }
  if (keys.length) summary.types.legacyAgent = keys.length;
  content.sections.legacyAgent = r.section;
  return out;
}

/** A content whose `$secretValue` markers (sites of validatePolicyContent) are replaced by references. */
export function withSecretRefs(content: PolicyContentV1, sites: Array<SecretValueSite & { id: string }>): PolicyContentV1 {
  const copy = JSON.parse(JSON.stringify(content)) as PolicyContentV1;
  const items = copy.sections.apple?.items ?? [];
  for (const s of sites) {
    if (s.itemId === ANDROID_SECTION_ITEM) {
      // The Android section: the path of its validation, apps named by their package.
      const at = androidNodeAt(copy.sections.android, androidPathText(s.path));
      if (!at || !isSecretValue(at.parent[at.key])) throw new Error('secret site without a secret value');
      at.parent[at.key] = { $secret: s.id };
      continue;
    }
    if (s.itemId === LEGACY_AGENT_SECTION_ITEM) {
      // The section of the bridge agent: the tokens of its validation, from the section.
      const at = legacyAgentNodeAt(copy.sections.legacyAgent, s.path);
      if (!at || !isSecretValue(at.parent[at.key])) throw new Error('secret site without a secret value');
      at.parent[at.key] = { $secret: s.id };
      continue;
    }
    const item = items.find((i) => i.id === s.itemId);
    if (!item) throw new Error('secret site of an unknown item');
    let node: unknown = item;
    for (let i = 0; i < s.path.length - 1; i++) node = (node as Record<string | number, unknown>)[s.path[i] as string];
    const last = s.path[s.path.length - 1];
    const parent = node as Record<string | number, unknown>;
    if (!isSecretValue(parent[last as string])) throw new Error('secret site without a secret value');
    parent[last as string] = { $secret: s.id };
  }
  return copy;
}

/** Does any `$secretValue` remain in a content (never stored)? */
export function hasSecretValue(v: unknown, depth = 0): boolean {
  if (depth > 64 || v === null || typeof v !== 'object') return false;
  if (Array.isArray(v)) return v.some((x) => hasSecretValue(x, depth + 1));
  if (Object.prototype.hasOwnProperty.call(v, '$secretValue')) return true;
  return Object.values(v as Record<string, unknown>).some((x) => hasSecretValue(x, depth + 1));
}

/** The text of a path of the Android section from its tokens (androidPathTokens). */
export function androidPathText(tokens: Array<string | number>): string {
  let out = '';
  for (const t of tokens) {
    if (typeof t === 'number') out += `[${t}]`;
    else if (t.startsWith('@')) out += `[${t.slice(1)}]`;
    else out += out ? `.${t}` : t;
  }
  return out;
}

export { POLICY_MAX_CONTENT_BYTES, LEGACY_AGENT_SECTION_ITEM };
