import type { JsonValue } from '@obligarth/shared';
import { PlistData, PlistDate, PlistError, PlistReal, type PlistValue } from '../../apple/commands/plist';
import { RawProfileError, plistToTypedJson } from '../apple/plistRead';
import { BplistError, readAnyPlist } from './internal/bplist';
import { MAX_CONFIG_BYTES, checkConfigValue, suspectSecretKeys } from './appConfigValues';

// =============================================================================
// The import of a property list into the AppConfig editor (POST /api/mdm/app-config/plist-import; P0-7 §4.5, T7):
// pure, loaded by the unit tests. An XML property list is read by the strict reader of the commands (no internal
// DTD, the five predefined entities and character references only), a binary one by the bounded bplist reader of
// T5; the root is a dictionary, turned into the typed JSON of the configurations (plistToTypedJson: $int beyond
// 2^53, $real of integer value, $date, $data), then checked as a configuration would be at its publication
// (checkConfigValue: 10 levels, $int of at most 2^53, $data of 64 KiB at most; 64 KiB of JSON). The keys whose name
// evokes a secret are listed for the console (suspectSecrets: paths, never a value); nothing is stored nor logged.
// =============================================================================

export const PLIST_IMPORT_MAX_BYTES = 256 * 1024;

export type PlistImportErrorCode = 'too_large' | 'invalid_plist' | 'not_a_dictionary' | 'invalid_value';

export class PlistImportError extends Error {
  readonly code: PlistImportErrorCode;
  /** Where (a path of keys, a reason), never a value. */
  readonly detail: string | null;
  constructor(code: PlistImportErrorCode, detail: string | null = null) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'PlistImportError';
    this.code = code;
    this.detail = detail;
  }
}

export interface PlistImportResult {
  config: Record<string, JsonValue>;
  suspectSecrets: string[];
}

const isDict = (v: PlistValue): v is Record<string, PlistValue> => !!v && typeof v === 'object' && !Array.isArray(v)
  && !(v instanceof PlistData) && !(v instanceof PlistDate) && !(v instanceof PlistReal);

/** Reads an imported property list (XML or binary) as a managed configuration. Throws PlistImportError. */
export function importConfigPlist(bytes: Buffer): PlistImportResult {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0) throw new PlistImportError('invalid_plist', 'empty');
  if (bytes.length > PLIST_IMPORT_MAX_BYTES) throw new PlistImportError('too_large');
  let root: PlistValue;
  try {
    root = readAnyPlist(bytes);
  } catch (err) {
    if (err instanceof PlistError || err instanceof BplistError) throw new PlistImportError('invalid_plist');
    throw err;
  }
  if (!isDict(root)) throw new PlistImportError('not_a_dictionary');
  let config: JsonValue;
  try {
    config = plistToTypedJson(root);
  } catch (err) {
    if (err instanceof RawProfileError) throw new PlistImportError('invalid_value', err.code === 'too_deep' ? 'too deep' : 'a key or a value no configuration holds');
    throw err;
  }
  const problem = checkConfigValue(config, 0, 'config');
  if (problem) throw new PlistImportError('invalid_value', problem);
  if (Buffer.byteLength(JSON.stringify(config), 'utf8') > MAX_CONFIG_BYTES) throw new PlistImportError('too_large', 'the configuration exceeds 64 KiB');
  return { config: config as Record<string, JsonValue>, suspectSecrets: suspectSecretKeys(config) };
}
