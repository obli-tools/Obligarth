import type { AppConfigConstraint, AppConfigField, AppConfigGroup, AppConfigLocalized, AppConfigSpec, AppConfigValueType, JsonValue } from '@obligarth/shared';
import { STRICT_XML_MAX_BYTES, StrictXmlError, localName, parseStrictXml, type XmlElement } from './strictXml';

// =============================================================================
// An AppConfig specification file (the XML format "managedAppConfiguration" of the AppConfig community) read into the
// shared AppConfigSpec (P0-7 §4.5, T7): the console generates the form of AppConfigEditor from it, the publication of
// an assignment checks the configuration against it (validateAppConfig). Pure: the unit tests load it.
//
// The format as read here (to confirm against the published specification, appconfig.org "Specification XML
// format", version 1: the names below are those of its examples; the exact XSD was not available when this was
// written, and anything this reader does not know is ignored with a warning, never refused):
//   <managedAppConfiguration>
//     <version>1</version>                         the version of the file (kept out of the spec: informative)
//     <bundleId>com.example.app</bundleId>         the app it describes (compared with the catalog's identifier)
//     <dict>
//       <string|integer|real|boolean|date|stringArray|integerArray keyName="…">
//         <defaultValue><value>…</value>…</defaultValue>     (one <value>, several for an array; the text of
//                                                             <defaultValue> itself when it has no <value>)
//         <constraint nullable="true|false" min="…" max="…" pattern="…">
//           <values><value>…</value>…</values>               (a closed list)
//         </constraint>
//       </…>
//     </dict>
//     <presentation defaultLocale="en-US">
//       <fieldGroup>
//         <name><language value="en-US">…</language>…</name>
//         <field keyName="…" type="input|select|checkbox|…">
//           <label><language value="en-US">…</language></label>
//           <description><language value="en-US">…</language></description>
//           <options>…</options>                     (the labels of a closed list: not used by this reader)
//         </field>
//       </fieldGroup>
//     </presentation>
//   </managedAppConfiguration>
// Extensions read when present (not in the published examples): required="true" on a key or on its <constraint>
// (the key must be given: an error at the publication when it is missing).
// Normalisation: a language tag becomes its primary subtag in lower case ('en-US' → 'en'; the first text of a
// language wins); a text without <language> belongs to the defaultLocale (else 'en'). Values in the typed JSON of
// the configurations: an integer beyond 2^53 is refused (a warning, the default dropped), a real of integer value is
// {"$real": n}, a date {"$date": "<UTC>"}. Keys of the presentation the dict does not declare: a warning. Keys the
// presentation does not place: a last group without a name (all the keys when there is no presentation).
// Bounds: the strict XML reader's (256 KiB, 24 levels, 50 000 nodes, no DTD), 1 000 keys, 100 warnings.
// =============================================================================

export const APP_CONFIG_SPEC_MAX_KEYS = 1000;
const MAX_WARNINGS = 100;
const MAX_LABEL = 1000;
const MAX_DESCRIPTION = 4000;
const MAX_PATTERN = 512;
const MAX_VALUES = 500;
const KEY_NAME_RE = /^[^\u0000-\u001f\u007f]{1,255}$/;
const BUNDLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;
const LANG_RE = /^[A-Za-z]{2,8}(?:[-_][A-Za-z0-9]{1,8})*$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$/;
const INT_LIMIT = 2n ** 53n;

const KEY_TYPES: ReadonlySet<string> = new Set(['string', 'integer', 'real', 'boolean', 'date', 'stringArray', 'integerArray']);

export type AppConfigSpecWarningCode = 'unknown_element' | 'unknown_attribute' | 'invalid_value' | 'duplicate_key' | 'unknown_field'
  | 'too_many_keys';

/** A part of the file this reader ignored: where (a path of element names, a key name), never a value. */
export interface AppConfigSpecWarning {
  code: AppConfigSpecWarningCode;
  path: string;
}

export type AppConfigSpecErrorCode = 'invalid_xml' | 'not_appconfig' | 'no_keys' | 'invalid_bundle_id';

export class AppConfigSpecError extends Error {
  readonly code: AppConfigSpecErrorCode;
  /** The strict reader's refusal (doctype, entity, too_deep…) when the XML itself is refused. */
  readonly reason: string | null;
  constructor(code: AppConfigSpecErrorCode, message: string, reason: string | null = null) {
    super(message);
    this.name = 'AppConfigSpecError';
    this.code = code;
    this.reason = reason;
  }
}

export interface ParsedAppConfigSpec {
  spec: AppConfigSpec;
  warnings: AppConfigSpecWarning[];
}

class Warnings {
  readonly list: AppConfigSpecWarning[] = [];
  add(code: AppConfigSpecWarningCode, path: string): void {
    if (this.list.length < MAX_WARNINGS) this.list.push({ code, path: path.slice(0, 300) });
  }
}

const trimmed = (el: XmlElement): string => el.text.trim();

/** The primary subtag of a language tag in lower case; null when it is not one. */
function langOf(tag: string | undefined): string | null {
  if (!tag || !LANG_RE.test(tag)) return null;
  return tag.split(/[-_]/)[0].toLowerCase();
}

/** A localized text: its <language value=…> children, or its own text for the default language. */
function localized(el: XmlElement, defaultLang: string, max: number, path: string, w: Warnings): AppConfigLocalized | undefined {
  const out: AppConfigLocalized = {};
  for (const c of el.children) {
    if (localName(c.name) !== 'language') { w.add('unknown_element', `${path}/${c.name}`); continue; }
    const lang = langOf(c.attrs.value ?? c.attrs.lang ?? c.attrs['xml:lang']);
    if (!lang) { w.add('invalid_value', `${path}/language`); continue; }
    const t = trimmed(c).slice(0, max);
    if (t && !Object.prototype.hasOwnProperty.call(out, lang)) out[lang] = t;
  }
  if (el.children.length === 0) {
    const t = trimmed(el).slice(0, max);
    if (t) out[defaultLang] = t;
  }
  return Object.keys(out).length ? out : undefined;
}

/** A number of an attribute or a text; null when it is not one. */
function numberText(s: string | undefined): number | null {
  if (s === undefined) return null;
  const t = s.trim();
  if (!/^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$/.test(t)) return null;
  const n = Number(t);
  return Number.isFinite(n) ? n : null;
}

type Scalar = 'string' | 'integer' | 'real' | 'boolean' | 'date';

/** A scalar of the file as typed JSON (the stored form of a configuration); undefined when it does not fit. */
function scalarValue(type: Scalar, raw: string): JsonValue | undefined {
  switch (type) {
    case 'string': return raw;
    case 'integer': {
      const t = raw.trim();
      if (!/^[+-]?[0-9]{1,30}$/.test(t)) return undefined;
      const n = BigInt(t.replace(/^\+/, ''));
      if ((n < 0n ? -n : n) > INT_LIMIT) return undefined;
      const num = Number(n);
      return Number.isSafeInteger(num) ? num : { $int: n.toString(10) };
    }
    case 'real': {
      const n = numberText(raw);
      if (n === null) return undefined;
      return Number.isInteger(n) ? { $real: n } : n;
    }
    case 'boolean': {
      const t = raw.trim().toLowerCase();
      if (t === 'true' || t === '1') return true;
      if (t === 'false' || t === '0') return false;
      return undefined;
    }
    case 'date': {
      const t = raw.trim();
      const ms = DATE_RE.test(t) ? Date.parse(t) : NaN;
      if (!Number.isFinite(ms)) return undefined;
      return { $date: `${new Date(ms).toISOString().slice(0, 19)}Z` };
    }
  }
}

const elementType = (type: AppConfigValueType): Scalar => (type === 'stringArray' ? 'string' : type === 'integerArray' ? 'integer' : type as Scalar);
const isArrayType = (type: AppConfigValueType): boolean => type === 'stringArray' || type === 'integerArray';

/** The <value> children of an element (or its own text when it has none and `textFallback`). */
function valuesOf(el: XmlElement, textFallback: boolean, path: string, w: Warnings): string[] {
  const out: string[] = [];
  for (const c of el.children) {
    if (localName(c.name) === 'value') out.push(c.text);
    else w.add('unknown_element', `${path}/${c.name}`);
  }
  if (out.length === 0 && el.children.length === 0 && textFallback && el.text.trim() !== '') out.push(el.text);
  return out;
}

function readDefault(type: AppConfigValueType, el: XmlElement, path: string, w: Warnings): JsonValue | undefined {
  const raw = valuesOf(el, true, path, w);
  const st = elementType(type);
  if (isArrayType(type)) {
    const vals = raw.map((r) => scalarValue(st, r));
    if (vals.some((v) => v === undefined)) { w.add('invalid_value', path); return undefined; }
    return vals as JsonValue[];
  }
  if (raw.length === 0) return undefined;
  if (raw.length > 1) w.add('invalid_value', path);
  const v = scalarValue(st, raw[0]);
  if (v === undefined) w.add('invalid_value', path);
  return v;
}

function readConstraint(type: AppConfigValueType, el: XmlElement, path: string, w: Warnings): { constraint?: AppConfigConstraint; required: boolean } {
  const c: AppConfigConstraint = {};
  let required = false;
  for (const [name, value] of Object.entries(el.attrs)) {
    switch (name) {
      case 'nullable': c.nullable = value.trim().toLowerCase() === 'true'; break;
      case 'required': required = value.trim().toLowerCase() === 'true'; break;
      case 'min': case 'max': {
        const n = numberText(value);
        if (n === null) w.add('invalid_value', `${path}@${name}`);
        else c[name] = n;
        break;
      }
      case 'pattern':
        if (value.length > MAX_PATTERN) { w.add('invalid_value', `${path}@pattern`); break; }
        try { new RegExp(`^(?:${value})$`, 'u'); c.pattern = value; } catch { w.add('invalid_value', `${path}@pattern`); }
        break;
      default: w.add('unknown_attribute', `${path}@${name}`);
    }
  }
  for (const ch of el.children) {
    if (localName(ch.name) !== 'values') { w.add('unknown_element', `${path}/${ch.name}`); continue; }
    const st = elementType(type);
    const vals: JsonValue[] = [];
    for (const r of valuesOf(ch, false, `${path}/values`, w).slice(0, MAX_VALUES)) {
      const v = scalarValue(st, r);
      if (v === undefined) w.add('invalid_value', `${path}/values`);
      else vals.push(v);
    }
    if (vals.length) c.values = vals;
  }
  return { ...(Object.keys(c).length ? { constraint: c } : {}), required };
}

function readKey(el: XmlElement, path: string, w: Warnings): AppConfigField | null {
  const type = localName(el.name) as AppConfigValueType;
  const key = el.attrs.keyName;
  if (key === undefined || !KEY_NAME_RE.test(key)) { w.add('invalid_value', `${path}@keyName`); return null; }
  const at = `${path}[${key}]`;
  const field: AppConfigField = { key, type };
  for (const name of Object.keys(el.attrs)) {
    if (name === 'required') { if (el.attrs.required.trim().toLowerCase() === 'true') field.required = true; }
    else if (name !== 'keyName') w.add('unknown_attribute', `${at}@${name}`);
  }
  for (const c of el.children) {
    const n = localName(c.name);
    if (n === 'defaultValue') {
      const d = readDefault(type, c, `${at}/defaultValue`, w);
      if (d !== undefined) field.defaultValue = d;
    } else if (n === 'constraint') {
      const { constraint, required } = readConstraint(type, c, `${at}/constraint`, w);
      if (constraint) field.constraint = constraint;
      if (required) field.required = true;
    } else w.add('unknown_element', `${at}/${c.name}`);
  }
  return field;
}

interface Presented {
  groups: Array<{ name?: AppConfigLocalized; keys: string[] }>;
  labels: Map<string, { label?: AppConfigLocalized; description?: AppConfigLocalized }>;
}

function readPresentation(el: XmlElement, known: Set<string>, w: Warnings): Presented {
  const out: Presented = { groups: [], labels: new Map() };
  const lang = langOf(el.attrs.defaultLocale) ?? 'en';
  for (const name of Object.keys(el.attrs)) if (name !== 'defaultLocale') w.add('unknown_attribute', `presentation@${name}`);
  const placed = new Set<string>();
  for (const g of el.children) {
    if (localName(g.name) !== 'fieldGroup') { w.add('unknown_element', `presentation/${g.name}`); continue; }
    const group: { name?: AppConfigLocalized; keys: string[] } = { keys: [] };
    for (const c of g.children) {
      const n = localName(c.name);
      if (n === 'name') { group.name = localized(c, lang, MAX_LABEL, 'presentation/fieldGroup/name', w); continue; }
      if (n !== 'field') { w.add('unknown_element', `presentation/fieldGroup/${c.name}`); continue; }
      const key = c.attrs.keyName;
      if (key === undefined || !known.has(key)) { w.add('unknown_field', `presentation/fieldGroup/field[${(key ?? '').slice(0, 255)}]`); continue; }
      const at = `presentation/fieldGroup/field[${key}]`;
      const texts: { label?: AppConfigLocalized; description?: AppConfigLocalized } = out.labels.get(key) ?? {};
      for (const f of c.children) {
        const fn = localName(f.name);
        if (fn === 'label') texts.label = texts.label ?? localized(f, lang, MAX_LABEL, `${at}/label`, w);
        else if (fn === 'description') texts.description = texts.description ?? localized(f, lang, MAX_DESCRIPTION, `${at}/description`, w);
        else if (fn !== 'options') w.add('unknown_element', `${at}/${f.name}`);
      }
      out.labels.set(key, texts);
      if (!placed.has(key)) { placed.add(key); group.keys.push(key); }
    }
    if (group.keys.length) out.groups.push(group);
  }
  return out;
}

/** Reads an AppConfig specification file (bytes or text, 256 KiB at most). Throws AppConfigSpecError. */
export function parseAppConfigSpec(input: Buffer | string): ParsedAppConfigSpec {
  let root: XmlElement;
  try {
    root = parseStrictXml(input);
  } catch (err) {
    if (err instanceof StrictXmlError) throw new AppConfigSpecError('invalid_xml', err.message, err.code);
    throw err;
  }
  if (localName(root.name) !== 'managedAppConfiguration') throw new AppConfigSpecError('not_appconfig', 'the root is not <managedAppConfiguration>');
  const w = new Warnings();
  let bundleId: string | undefined;
  let dict: XmlElement | null = null;
  let presentation: XmlElement | null = null;
  for (const c of root.children) {
    switch (localName(c.name)) {
      case 'version': break;
      case 'bundleId': {
        const b = trimmed(c);
        if (!BUNDLE_ID_RE.test(b)) throw new AppConfigSpecError('invalid_bundle_id', 'the <bundleId> is not a bundle identifier');
        bundleId = b;
        break;
      }
      case 'dict': if (!dict) dict = c; else w.add('unknown_element', 'dict'); break;
      case 'presentation': if (!presentation) presentation = c; else w.add('unknown_element', 'presentation'); break;
      default: w.add('unknown_element', c.name);
    }
  }
  const fields: AppConfigField[] = [];
  const known = new Set<string>();
  for (const c of dict?.children ?? []) {
    const n = localName(c.name);
    if (!KEY_TYPES.has(n)) { w.add('unknown_element', `dict/${c.name}${c.attrs.keyName ? `[${c.attrs.keyName.slice(0, 255)}]` : ''}`); continue; }
    if (fields.length >= APP_CONFIG_SPEC_MAX_KEYS) { w.add('too_many_keys', 'dict'); break; }
    const f = readKey(c, `dict/${n}`, w);
    if (!f) continue;
    if (known.has(f.key)) { w.add('duplicate_key', `dict/${n}[${f.key}]`); continue; }
    known.add(f.key);
    fields.push(f);
  }
  if (fields.length === 0) throw new AppConfigSpecError('no_keys', 'the <dict> declares no key');
  const presented = presentation ? readPresentation(presentation, known, w) : { groups: [], labels: new Map() } as Presented;
  for (const f of fields) {
    const t = presented.labels.get(f.key);
    if (t?.label) f.label = t.label;
    if (t?.description) f.description = t.description;
  }
  const groups: AppConfigGroup[] = presented.groups.map((g) => ({ ...(g.name ? { name: g.name } : {}), keys: g.keys }));
  const placed = new Set(groups.flatMap((g) => g.keys));
  const rest = fields.map((f) => f.key).filter((k) => !placed.has(k));
  if (rest.length) groups.push({ keys: rest });
  return { spec: { version: 1, ...(bundleId ? { bundleId } : {}), fields, groups }, warnings: w.list };
}

/** Is the bundle id of a specification the app's (compared without case, like the device does)? */
export function specFitsApp(spec: AppConfigSpec, identifier: string): boolean {
  return spec.bundleId === undefined || spec.bundleId.toLowerCase() === identifier.toLowerCase();
}

export { STRICT_XML_MAX_BYTES as APP_CONFIG_SPEC_MAX_BYTES };
