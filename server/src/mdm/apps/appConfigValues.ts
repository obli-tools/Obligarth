import { isSecretRef } from '@obligarth/shared';

// =============================================================================
// The values of a managed app configuration (AppleAppOptions.config; P0-7 §4.5, T7): pure, loaded by the unit tests.
//   - plist-compatible JSON: strings, booleans, finite numbers (an integer stays an <integer>, any other number a
//     <real>: plistFromJson), arrays and dictionaries, 10 levels at most, no null;
//   - the typed markers of the policies (policyContent.ts, plistFromTypedJson), each an object of one key:
//       {"$int": "<decimal>"}  an integer of at most 2^53 in absolute value (a JSON integer is admitted and stored as
//                               its decimal text, the form plistFromTypedJson reads);
//       {"$real": n}           a finite number written as a <real> (1.0 stays a real);
//       {"$date": "<ISO 8601>"} a date with its offset (written in UTC, to the second);
//       {"$data": "<base64>"}  standard base64 of 64 KiB at most once decoded;
//     an object of one key that starts with '$' and is not one of these is refused (never written as a dictionary);
//   - the strings keep their variables ({{device.name}}…: POLICY_VARIABLES, resolved at the rendering);
//   - secrets ({"$secret"}, {"$secretValue"}) are refused by the caller before (appConfigSecretUnsupported).
// A configuration without a marker is given back as it is (same keys, same order: the same valueHash as before T7).
// =============================================================================

export const MAX_CONFIG_DEPTH = 10;
export const MAX_CONFIG_BYTES = 64 * 1024;
/** The largest $data, decoded. */
export const MAX_CONFIG_DATA_BYTES = 64 * 1024;
/** The largest |$int| (2^53). */
const INT_LIMIT = 2n ** 53n;

const INT_TEXT_RE = /^-?[0-9]{1,30}$/;
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

/** The key of an object of one key that starts with '$' (a typed marker, known or not); null otherwise. */
export function markerKey(v: unknown): string | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const keys = Object.keys(v);
  return keys.length === 1 && keys[0].startsWith('$') ? keys[0] : null;
}

/** The decoded length of a canonical base64 text. */
function base64Bytes(s: string): number {
  const pad = s.endsWith('==') ? 2 : s.endsWith('=') ? 1 : 0;
  return (s.length / 4) * 3 - pad;
}

/** The problem of a typed marker; null when it is valid. */
function markerProblem(key: string, x: unknown, path: string): string | null {
  switch (key) {
    case '$int': {
      let n: bigint;
      if (typeof x === 'number') {
        if (!Number.isInteger(x)) return `${path}: $int is not an integer`;
        n = BigInt(x);
      } else if (typeof x === 'string' && INT_TEXT_RE.test(x)) {
        n = BigInt(x);
      } else return `${path}: $int is not an integer`;
      return (n < 0n ? -n : n) <= INT_LIMIT ? null : `${path}: $int beyond 2^53`;
    }
    case '$real':
      return typeof x === 'number' && Number.isFinite(x) ? null : `${path}: $real is not a finite number`;
    case '$date':
      return typeof x === 'string' && DATE_RE.test(x) && Number.isFinite(Date.parse(x)) ? null : `${path}: $date is not an ISO 8601 date`;
    case '$data':
      if (typeof x !== 'string' || !BASE64_RE.test(x) || x.length % 4 !== 0) return `${path}: $data is not base64`;
      return base64Bytes(x) <= MAX_CONFIG_DATA_BYTES ? null : `${path}: $data beyond 64 KiB`;
    default:
      return `${path}: unknown typed value ${key.slice(0, 32)}`;
  }
}

/** The problem of a value of a managed configuration (path and reason, never the value); null when it is valid. */
export function checkConfigValue(v: unknown, depth = 0, path = 'config'): string | null {
  if (depth > MAX_CONFIG_DEPTH) return `${path}: too deep`;
  if (v === null || v === undefined) return `${path}: null is not a plist value`;
  if (typeof v === 'string' || typeof v === 'boolean') return null;
  if (typeof v === 'number') return Number.isFinite(v) ? null : `${path}: not a finite number`;
  if (Array.isArray(v)) {
    for (const [i, x] of v.entries()) { const e = checkConfigValue(x, depth + 1, `${path}[${i}]`); if (e) return e; }
    return null;
  }
  if (typeof v === 'object') {
    const marker = markerKey(v);
    if (marker !== null) return markerProblem(marker, (v as Record<string, unknown>)[marker], path);
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      if (!k || k.length > 255) return `${path}: key length`;
      const e = checkConfigValue(x, depth + 1, `${path}.${k}`);
      if (e) return e;
    }
    return null;
  }
  return `${path}: not a plist value`;
}

/** A checked configuration in its stored form: a {"$int": <JSON integer>} becomes {"$int": "<decimal>"}; every other
 *  value is the same object (a configuration without such a marker is returned as it is). */
export function canonicalConfigValue<T>(v: T): T {
  if (Array.isArray(v)) {
    let changed = false;
    const out = v.map((x) => { const c = canonicalConfigValue(x); if (c !== x) changed = true; return c; });
    return (changed ? out : v) as T;
  }
  if (v && typeof v === 'object') {
    if (markerKey(v) === '$int' && typeof (v as unknown as { $int: unknown }).$int === 'number') {
      return { $int: BigInt((v as unknown as { $int: number }).$int).toString(10) } as T;
    }
    if (markerKey(v) !== null) return v;
    let changed = false;
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
      const c = canonicalConfigValue(x);
      if (c !== x) changed = true;
      out[k] = c;
    }
    return (changed ? out : v) as T;
  }
  return v;
}

/** Does a value hold a secret (a reference, or a value typed to become one)? */
export function holdsConfigSecret(v: unknown, depth = 0): boolean {
  if (depth > MAX_CONFIG_DEPTH + 1 || !v || typeof v !== 'object') return false;
  if (isSecretRef(v) || Object.prototype.hasOwnProperty.call(v, '$secretValue')) return true;
  return (Array.isArray(v) ? v : Object.values(v as Record<string, unknown>)).some((x) => holdsConfigSecret(x, depth + 1));
}

/** Words of a key name that suggest a secret (an imported plist: reported, never stored nor logged by the import). */
const SUSPECT_WORDS = new Set(['password', 'passwd', 'pwd', 'passphrase', 'passcode', 'secret', 'secrets', 'token', 'tokens', 'key', 'keys',
  'apikey', 'pin', 'credential', 'credentials', 'privatekey', 'secretkey', 'accesskey']);
const SUSPECT_PARTS_RE = /password|passphrase|secret|token|apikey|privatekey|credential/i;

/** Does a key name evoke a secret ('userPassword', 'api_key', 'AuthToken', 'key'…; not 'keyboardLayout')? */
export function suspectSecretKey(k: string): boolean {
  if (SUSPECT_PARTS_RE.test(k)) return true;
  const words = k.split(/[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])/).filter(Boolean).map((w) => w.toLowerCase());
  return words.some((w) => SUSPECT_WORDS.has(w));
}

/** The paths of the keys of a configuration whose name evokes a secret (password, secret, token, key…), 100 at most. */
export function suspectSecretKeys(v: unknown, path = '', depth = 0, out: string[] = []): string[] {
  if (depth > MAX_CONFIG_DEPTH + 1 || out.length >= 100 || !v || typeof v !== 'object') return out;
  if (Array.isArray(v)) {
    v.forEach((x, i) => suspectSecretKeys(x, `${path}[${i}]`, depth + 1, out));
    return out;
  }
  if (markerKey(v) !== null) return out;
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    const p = path ? `${path}.${k}` : k;
    if (suspectSecretKey(k) && out.length < 100) out.push(p);
    suspectSecretKeys(x, p, depth + 1, out);
  }
  return out;
}
