// =============================================================================
// AppConfig specification of an app and the check of a managed configuration against it (P0-7 §5, T6/T7): pure,
// without the DOM, shared by the console (AppConfigEditor: the form generated from the specification, the issues
// shown at each change) and the server (the check at the publication, app_config_specs).
//   - the values are those of AppleAppOptions.config: plist-compatible JSON with the typed markers of policyContent.ts
//     ($int, $real, $date, $data), read through the same helpers as the generated forms of P0-2 (formValues.ts);
//   - a string that names a variable ({{device.name}}…) is admitted for every scalar type, and for an element of an
//     array: it is resolved, and so checked, at the rendering of the device's command;
//   - a key the specification does not know is a warning (the AppConfig file may lag behind the app), never an error.
// =============================================================================
import type { JsonValue } from './policyContent';
import { typedValueKind } from './policyContent';
import { bytesOf, dateOf, numberOf } from './apple/formValues';

/** The types of a key of an AppConfig specification (the AppConfig XML schema of the AppConfig community). */
export const APP_CONFIG_VALUE_TYPES = [
  'string', 'integer', 'real', 'boolean', 'date', 'data', 'stringArray', 'integerArray', 'dict',
] as const;
export type AppConfigValueType = typeof APP_CONFIG_VALUE_TYPES[number];

/** A text in several languages: language code (en, fr…) → text; the console falls back to 'en'. */
export type AppConfigLocalized = Record<string, string>;

export interface AppConfigConstraint {
  /** The key may be given as null (an AppConfig "nullable" key). */
  nullable?: boolean;
  /** Bounds of a number (integer, real, and every element of an integerArray). */
  min?: number;
  max?: number;
  /** A regular expression the whole string matches (string, and every element of a stringArray). */
  pattern?: string;
  /** The values admitted (a closed list of the specification). */
  values?: JsonValue[];
}

export interface AppConfigField {
  key: string;
  type: AppConfigValueType;
  required?: boolean;
  defaultValue?: JsonValue;
  constraint?: AppConfigConstraint;
  label?: AppConfigLocalized;
  description?: AppConfigLocalized;
}

export interface AppConfigGroup {
  name?: AppConfigLocalized;
  /** The keys of the group, in the order of the form. */
  keys: string[];
}

export interface AppConfigSpec {
  version: 1;
  /** The bundle id the specification was written for (an AppConfig file names it). */
  bundleId?: string;
  fields: AppConfigField[];
  groups: AppConfigGroup[];
}

export const APP_CONFIG_ISSUE_CODES = ['required', 'type', 'min', 'max', 'pattern', 'values', 'unknown_key'] as const;
export type AppConfigIssueCode = typeof APP_CONFIG_ISSUE_CODES[number];

export interface AppConfigIssue {
  key: string;
  code: AppConfigIssueCode;
  severity: 'error' | 'warning';
}

/** A pattern longer than this is not evaluated (a specification is the tenant's: bounded work per value). */
const PATTERN_MAX = 512;
/** A string longer than this is not matched against a pattern (same reason): reported as 'pattern'. */
const PATTERN_SUBJECT_MAX = 4096;
const VARIABLE_RE = /\{\{[^{}]*\}\}/;

/** Does a value name a variable ({{…}}), resolved at the rendering? */
export function holdsConfigVariable(v: unknown): v is string {
  return typeof v === 'string' && VARIABLE_RE.test(v);
}

function isPlainObject(v: unknown): v is Record<string, JsonValue> {
  return !!v && typeof v === 'object' && !Array.isArray(v) && typedValueKind(v) === null;
}

/** An integer value: a safe integer number, or a $int. */
function integerOf(v: unknown): number | null {
  if (typeof v === 'number') return Number.isInteger(v) ? v : null;
  return typedValueKind(v) === 'int' ? numberOf(v) : null;
}

/** A real value: a finite number, a $real or a $int. */
function realOf(v: unknown): number | null {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  const k = typedValueKind(v);
  return k === 'real' || k === 'int' ? numberOf(v) : null;
}

type Scalar = 'string' | 'integer' | 'real' | 'boolean' | 'date' | 'data';

/** Is a scalar of its type (a variable admitted)? */
function scalarFits(type: Scalar, v: unknown): boolean {
  if (holdsConfigVariable(v)) return true;
  switch (type) {
    case 'string': return typeof v === 'string';
    case 'integer': return integerOf(v) !== null;
    case 'real': return realOf(v) !== null;
    case 'boolean': return typeof v === 'boolean';
    case 'date': return dateOf(v) !== null;
    case 'data': return bytesOf(v) !== null;
  }
}

/** Two values alike for a closed list (a number and its typed marker alike). */
function sameValue(a: unknown, b: unknown): boolean {
  const na = realOf(a);
  const nb = realOf(b);
  if (na !== null || nb !== null) return na !== null && na === nb;
  const da = dateOf(a);
  const db = dateOf(b);
  if (da !== null || db !== null) return da !== null && db !== null && Date.parse(da) === Date.parse(db);
  return JSON.stringify(a) === JSON.stringify(b);
}

function patternMatches(pattern: string, s: string): boolean | null {
  if (pattern.length > PATTERN_MAX) return null;               // not evaluated
  if (s.length > PATTERN_SUBJECT_MAX) return false;
  let re: RegExp;
  try { re = new RegExp(`^(?:${pattern})$`, 'u'); } catch { return null; }
  return re.test(s);
}

/** The constraint issues of one scalar (never a variable: checked at the rendering). */
function scalarIssues(type: Scalar, v: unknown, c: AppConfigConstraint | undefined): AppConfigIssueCode[] {
  if (!c || holdsConfigVariable(v)) return [];
  const out: AppConfigIssueCode[] = [];
  if (type === 'integer' || type === 'real') {
    const n = type === 'integer' ? integerOf(v) : realOf(v);
    if (n !== null && typeof c.min === 'number' && n < c.min) out.push('min');
    if (n !== null && typeof c.max === 'number' && n > c.max) out.push('max');
  }
  if (type === 'string' && typeof v === 'string' && typeof c.pattern === 'string' && c.pattern !== '') {
    if (patternMatches(c.pattern, v) === false) out.push('pattern');
  }
  if (Array.isArray(c.values) && c.values.length > 0 && !c.values.some((x) => sameValue(x, v))) out.push('values');
  return out;
}

/** The issues of the value of one key against its field. */
function fieldIssues(f: AppConfigField, v: JsonValue): AppConfigIssueCode[] {
  if (v === null) return f.constraint?.nullable ? [] : ['type'];
  switch (f.type) {
    case 'string': case 'integer': case 'real': case 'boolean': case 'date': case 'data':
      return scalarFits(f.type, v) ? scalarIssues(f.type, v, f.constraint) : ['type'];
    case 'stringArray': case 'integerArray': {
      if (!Array.isArray(v)) return ['type'];
      const el: Scalar = f.type === 'stringArray' ? 'string' : 'integer';
      if (!v.every((x) => scalarFits(el, x))) return ['type'];
      const out: AppConfigIssueCode[] = [];
      // The closed list and the bounds apply to every element.
      for (const x of v) for (const code of scalarIssues(el, x, f.constraint)) if (!out.includes(code)) out.push(code);
      return out;
    }
    case 'dict':
      return isPlainObject(v) ? [] : ['type'];
  }
}

/** The issues of a managed configuration against an AppConfig specification: errors for a key of the specification
 *  missing ('required'), of another type ('type'), out of its bounds, pattern or closed list; a warning for a key the
 *  specification does not know ('unknown_key'). Pure: no I/O, the order of the fields then of the unknown keys. */
export function validateAppConfig(spec: AppConfigSpec, config: Record<string, JsonValue> | null | undefined): AppConfigIssue[] {
  const issues: AppConfigIssue[] = [];
  const values: Record<string, JsonValue> = config && typeof config === 'object' && !Array.isArray(config) ? config : {};
  const known = new Set<string>();
  for (const f of spec.fields) {
    known.add(f.key);
    if (!Object.prototype.hasOwnProperty.call(values, f.key) || values[f.key] === undefined) {
      if (f.required) issues.push({ key: f.key, code: 'required', severity: 'error' });
      continue;
    }
    for (const code of fieldIssues(f, values[f.key])) issues.push({ key: f.key, code, severity: 'error' });
  }
  for (const k of Object.keys(values)) {
    if (!known.has(k)) issues.push({ key: k, code: 'unknown_key', severity: 'warning' });
  }
  return issues;
}

/** Does the configuration pass (no error; warnings admitted)? */
export function appConfigAccepted(issues: readonly AppConfigIssue[]): boolean {
  return !issues.some((i) => i.severity === 'error');
}
