// =============================================================================
// The values of a generated form (lot P0-2 §5): pure, without the DOM, shared
// by the Apple editor and the other generated forms (P0-7, P0-3).
//   - paths: read, set and delete a value at a path, returning new objects,
//     the other keys untouched and in their order;
//   - booleans in three states: an absent key is the device's default
//     (D-P02-5), never written as false;
//   - typed values ($int, $real, $date, $data of policyContent.ts): a marker
//     is kept as long as the value fits it;
//   - variants (the Kerberos extension of the extensible single sign-on): the
//     keys of the variant the values match, else the entry's;
//   - the keys the schema does not know, kept as they are (the "other keys
//     (JSON)" area of the editor);
//   - the badges of a key (iOS x+, supervised, not in User Enrollment,
//     deprecated), from availability.ts: a deprecated key is never blocked.
//
// Invariant: toFormState(entry, values) then fromFormState(entry, state)
// gives back the same values (same keys in the same order, same leaves, hence
// the same valueHash) as long as nothing is edited; so does every setter given
// back the value it read (setAt(v, p, getAt(v, p)), setTriState(v, p,
// triStateOf(v, p)), numberToValue(numberOf(x), type, x), dateToValue(dateOf(x)),
// bytesToValue(bytesOf(x).base64)).
// =============================================================================
import type { UnavailableReason } from '../effective';
import { typedValueKind, type JsonValue } from '../policyContent';
import { availability, deprecatedSince, type AvailabilityFacts } from './availability';
import { subkeyNamed, type AppleOs, type OsSupport, type SchemaEntry, type SchemaKey, type SchemaKeyType, type SchemaVariant } from './catalog';

export type FormPath = Array<string | number>;
type JsonObject = { [k: string]: JsonValue };

const isObject = (v: unknown): v is JsonObject => !!v && typeof v === 'object' && !Array.isArray(v);

// ── Paths ────────────────────────────────────────────────────────────────────

/** The value at `path` (undefined when a step is missing). */
export function getAt(value: JsonValue | undefined, path: FormPath): JsonValue | undefined {
  let node: JsonValue | undefined = value;
  for (const step of path) {
    if (Array.isArray(node) && typeof step === 'number') node = node[step];
    else if (isObject(node) && typeof step === 'string' && Object.prototype.hasOwnProperty.call(node, step)) node = node[step];
    else return undefined;
  }
  return node;
}

/** A copy of `value` with `v` at `path`: an existing key keeps its place, a new one comes last; the missing steps are
 *  created (an array when the next step is an index). The other keys are the same objects. */
export function setAt<T extends JsonValue | undefined>(value: T, path: FormPath, v: JsonValue): JsonValue {
  if (path.length === 0) return v;
  const [step, ...rest] = path;
  if (typeof step === 'number') {
    const arr: JsonValue[] = Array.isArray(value) ? [...value] : [];
    while (arr.length < step) arr.push(null);
    arr[step] = setAt(arr[step], rest, v);
    return arr;
  }
  const obj: JsonObject = isObject(value) ? { ...value } : {};
  const current = Object.prototype.hasOwnProperty.call(obj, step) ? obj[step] : undefined;
  obj[step] = setAt(current, rest, v);
  return obj;
}

/** A copy of `value` without the value at `path` (an array element is spliced out); `value` itself when nothing is
 *  there. */
export function deleteAt<T extends JsonValue | undefined>(value: T, path: FormPath): T | JsonValue {
  if (path.length === 0 || value === undefined) return value;
  const [step, ...rest] = path;
  if (Array.isArray(value) && typeof step === 'number') {
    if (step < 0 || step >= value.length) return value;
    const arr = [...value];
    if (rest.length === 0) arr.splice(step, 1);
    else {
      const inner = deleteAt(arr[step], rest) as JsonValue;
      if (inner === arr[step]) return value;
      arr[step] = inner;
    }
    return arr;
  }
  if (isObject(value) && typeof step === 'string') {
    if (!Object.prototype.hasOwnProperty.call(value, step)) return value;
    if (rest.length === 0) {
      const out: JsonObject = {};
      for (const [k, x] of Object.entries(value)) if (k !== step) out[k] = x;
      return out;
    }
    const obj: JsonObject = value;
    const inner = deleteAt(obj[step], rest) as JsonValue;
    return inner === obj[step] ? value : { ...obj, [step]: inner };
  }
  return value;
}

// ── Booleans in three states ────────────────────────────────────────────────

/** true, false, or undefined when the key is absent (or not a boolean): the device's default. */
export function triStateOf(values: JsonValue | undefined, path: FormPath): boolean | undefined {
  const v = getAt(values, path);
  return typeof v === 'boolean' ? v : undefined;
}

/** Sets a boolean, or removes the key (undefined: the device's default, D-P02-5). */
export function setTriState<T extends JsonValue | undefined>(values: T, path: FormPath, v: boolean | undefined): T | JsonValue {
  return v === undefined ? deleteAt(values, path) : setAt(values, path, v);
}

// ── Typed values ────────────────────────────────────────────────────────────

/** The number of a value: a JSON number, {"$int": "<decimal>"} or {"$real": n}; null otherwise. A $int beyond
 *  Number.MAX_SAFE_INTEGER loses precision here: numberText() keeps its digits. */
export function numberOf(v: unknown): number | null {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  const kind = typedValueKind(v);
  if (kind === 'int') return Number((v as { $int: string }).$int);
  if (kind === 'real') return (v as { $real: number }).$real;
  return null;
}

/** The decimal text of a number value (the exact digits of a $int); null when the value is not a number. */
export function numberText(v: unknown): string | null {
  if (typedValueKind(v) === 'int') return (v as { $int: string }).$int;
  const n = numberOf(v);
  return n === null ? null : String(n);
}

const INT_TEXT_RE = /^-?[0-9]{1,30}$/;

/** The value of a number typed in (a number, or the decimal text of an integer):
 *   - the previous value was a $real: a $real; a $int: a $int (when the number is an integer);
 *   - an integer key whose number is not a safe integer: a $int (its exact digits when given as text);
 *   - otherwise the plain number.
 *  null when the input is not a finite number. */
export function numberToValue(n: number | string, keyType: SchemaKeyType, previous?: JsonValue): JsonValue | null {
  const text = typeof n === 'string' ? n.trim() : null;
  const num = typeof n === 'number' ? n : text !== null && text !== '' ? Number(text) : NaN;
  if (!Number.isFinite(num)) return null;
  const prev = typedValueKind(previous);
  const intText = (): string | null => {
    if (text !== null && INT_TEXT_RE.test(text)) return text.replace(/^(-?)0+(?=\d)/, '$1');
    if (!Number.isInteger(num)) return null;
    try { return BigInt(num).toString(); } catch { return null; }
  };
  if (prev === 'real') return { $real: num };
  if (prev === 'int') {
    const t = intText();
    if (t !== null) return { $int: t };
  }
  if (keyType === 'integer') {
    const t = intText();
    if (t !== null && !Number.isSafeInteger(Number(t))) return { $int: t };
  }
  return num;
}

/** The RFC 3339 text of a {"$date"}; null otherwise. */
export function dateOf(v: unknown): string | null {
  return typedValueKind(v) === 'date' ? (v as { $date: string }).$date : null;
}

/** {"$date": text} for an RFC 3339 date-time (kept as typed: the identity on a value read); null when invalid. */
export function dateToValue(text: string): { $date: string } | null {
  const v = { $date: text };
  return typedValueKind(v) === 'date' ? v : null;
}

/** The size in bytes of base64 text (padding apart). */
export function base64Bytes(b64: string): number {
  const pad = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
  return Math.max(0, (b64.length / 4) * 3 - pad);
}

/** The content of a {"$data"} and its size in bytes; null otherwise. */
export function bytesOf(v: unknown): { base64: string; bytes: number } | null {
  if (typedValueKind(v) !== 'data') return null;
  const base64 = (v as { $data: string }).$data;
  return { base64, bytes: base64Bytes(base64) };
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Base64 of bytes (no Buffer nor btoa: shared runs in the server and in the browser). */
export function bytesToBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const n = (a << 16) | (b << 8) | c;
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    out += i + 1 < bytes.length ? B64[(n >> 6) & 63] : '=';
    out += i + 2 < bytes.length ? B64[n & 63] : '=';
  }
  return out;
}

/** {"$data": base64} of bytes, or of base64 text already encoded (kept as given); null when the text is not base64. */
export function bytesToValue(data: Uint8Array | string): { $data: string } | null {
  const v = { $data: typeof data === 'string' ? data : bytesToBase64(data) };
  return typedValueKind(v) === 'data' ? v : null;
}

// ── Variants and keys ───────────────────────────────────────────────────────

function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
  return JSON.stringify(a) === JSON.stringify(b);
}

/** The variant of the entry the values are of: every pair of its `when` holds; null when none matches. */
export function pickVariant(entry: SchemaEntry, values: JsonValue | undefined): SchemaVariant | null {
  if (!entry.variants?.length || !isObject(values)) return null;
  for (const v of entry.variants) {
    const pairs = Object.entries(v.when);
    if (pairs.length && pairs.every(([k, w]) => Object.prototype.hasOwnProperty.call(values, k) && sameJson(values[k], w))) return v;
  }
  return null;
}

/** The keys of a value: the matching variant's, else the entry's (inherited keys already merged by the generator). */
export function keysFor(entry: SchemaEntry, values: JsonValue | undefined): SchemaKey[] {
  return pickVariant(entry, values)?.keys ?? entry.keys;
}

/** The keys of a dictionary the schema does not know (in their order); none under an 'ANY' key. A dictionary without
 *  subkeys in the schema: all of its keys. */
export function unknownKeys(keys: readonly SchemaKey[] | undefined, obj: JsonValue | undefined): string[] {
  if (!isObject(obj)) return [];
  return Object.keys(obj).filter((k) => !subkeyNamed(keys as SchemaKey[] | undefined, k));
}

// ── Form state (top level of an item's values) ──────────────────────────────

/** The values of an item split for the form: the keys of the schema (variant included), the others, the order the
 *  value had. */
export interface FormState {
  /** The variant of the values when they match one. */
  variant: string | null;
  /** The keys of the schema present in the value. */
  fields: Record<string, JsonValue>;
  /** The keys the schema does not know (the "other keys (JSON)" area), kept as they are. */
  others: Record<string, JsonValue>;
  /** The order of the keys of the value read. */
  order: string[];
}

export function toFormState(entry: SchemaEntry, values: JsonValue | undefined): FormState {
  const obj: JsonObject = isObject(values) ? values : {};
  const keys = keysFor(entry, obj);
  const unknown = new Set(unknownKeys(keys, obj));
  const fields: Record<string, JsonValue> = {};
  const others: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(obj)) (unknown.has(k) ? others : fields)[k] = v;
  return { variant: pickVariant(entry, obj)?.id ?? null, fields, others, order: Object.keys(obj) };
}

/** The values of a form state: the keys read keep their order; a key added since comes after them, the schema's keys
 *  (in the schema's order) before the others. */
export function fromFormState(entry: SchemaEntry, state: FormState): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {};
  const has = (o: Record<string, JsonValue>, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
  for (const k of state.order) {
    if (has(state.fields, k)) out[k] = state.fields[k];
    else if (has(state.others, k)) out[k] = state.others[k];
  }
  const schemaOrder = keysFor(entry, { ...state.fields, ...state.others }).map((k) => k.name);
  const added = Object.keys(state.fields).filter((k) => !has(out, k))
    .sort((a, b) => {
      const ia = schemaOrder.indexOf(a);
      const ib = schemaOrder.indexOf(b);
      return (ia < 0 ? Number.MAX_SAFE_INTEGER : ia) - (ib < 0 ? Number.MAX_SAFE_INTEGER : ib);
    });
  for (const k of added) out[k] = state.fields[k];
  for (const k of Object.keys(state.others)) if (!has(out, k)) out[k] = state.others[k];
  return out;
}

// ── Badges of a key ─────────────────────────────────────────────────────────

export type AppleKeyBadge =
  /** The key needs a later version than its type. */
  | { kind: 'min_os'; os: AppleOs; version: string }
  /** Not supported on this OS. */
  | { kind: 'unsupported_os'; os: AppleOs }
  | { kind: 'supervised' }
  | { kind: 'no_user_enrollment' }
  /** Deprecated (a badge only: the key is still delivered, never blocked). */
  | { kind: 'deprecated'; since: string }
  /** Not available on a given device (availability.ts), with its reason. */
  | { kind: 'unavailable'; reason: UnavailableReason; detail?: string };

/** The facts the badges are computed for: an OS (iOS by default) and, optionally, a device. */
export interface KeyBadgeFacts {
  os?: AppleOs;
  device?: AvailabilityFacts;
}

const PLATFORM_OF_OS: Record<AppleOs, string> = { iOS: 'ios', macOS: 'macos', tvOS: 'tvos', visionOS: 'visionos', watchOS: 'watchos' };

/** The badges of a key of `entry` (iOS x+, supervised, not in User Enrollment, deprecated), and, for a device, the
 *  reason it is not available there (availability()). */
export function keyBadges(entry: SchemaEntry, key: SchemaKey, facts: KeyBadgeFacts = {}): AppleKeyBadge[] {
  const os: AppleOs = facts.os ?? 'iOS';
  const out: AppleKeyBadge[] = [];
  const typeOs = entry.os[os];
  const keyOs = key.os?.[os];
  if (!typeOs || typeOs.introduced === 'n/a' || keyOs?.introduced === 'n/a') out.push({ kind: 'unsupported_os', os });
  else if (keyOs?.introduced && keyOs.introduced !== typeOs.introduced) out.push({ kind: 'min_os', os, version: keyOs.introduced });
  if (supervisedOnly(keyOs) || supervisedOnly(typeOs)) out.push({ kind: 'supervised' });
  if (keyOs?.userEnrollment === 'forbidden' || typeOs?.userEnrollment === 'forbidden') out.push({ kind: 'no_user_enrollment' });
  const since = deprecatedSince(entry, key, PLATFORM_OF_OS[os]);
  if (since) out.push({ kind: 'deprecated', since });
  if (facts.device) {
    const a = availability(entry, key, facts.device);
    if (a.status === 'not_applicable') out.push({ kind: 'unavailable', reason: a.reason, ...(a.detail ? { detail: a.detail } : {}) });
  }
  return out;
}

/** Supervised devices only: a profile payload's supervised flag, or a declaration whose allowed enrollments are the
 *  supervised one only. */
function supervisedOnly(s: Partial<OsSupport> | undefined): boolean {
  if (!s) return false;
  if (s.supervised === true) return true;
  return Array.isArray(s.enrollments) && s.enrollments.length > 0 && s.enrollments.every((e) => e === 'supervised');
}

/** The badges of a type itself, shown once at the head of its form: the version of the OS that introduced it (iOS
 *  x+), supervised only, not in User Enrollment, deprecated; not on the OS when the type is not there. */
export function typeBadges(entry: SchemaEntry, facts: KeyBadgeFacts = {}): AppleKeyBadge[] {
  const os: AppleOs = facts.os ?? 'iOS';
  const s = entry.os[os];
  const out: AppleKeyBadge[] = [];
  if (!s || s.introduced === 'n/a') out.push({ kind: 'unsupported_os', os });
  else if (s.introduced) out.push({ kind: 'min_os', os, version: s.introduced });
  for (const b of keyBadges(entry, { name: '', type: 'string' }, facts)) if (b.kind !== 'unsupported_os') out.push(b);
  return out;
}
