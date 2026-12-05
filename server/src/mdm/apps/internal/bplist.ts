import { PlistData, PlistDate, PlistReal, looksLikeXmlPlist, parsePlist, type PlistDict, type PlistValue } from '../../../apple/commands/plist';

// =============================================================================
// A bounded reader of binary property lists ('bplist00'), as the Info.plist of an IPA usually is (P0-7 §4.3, D12: no
// dependency). Its values are those of the plist module of the commands (PlistValue): string, integer (number, or
// bigint beyond 2^53), PlistReal, PlistDate, PlistData, boolean, array, dictionary.
// Bounds and refusals of a hostile file:
//   - 100 000 objects at most, 32 levels at most, a string or a data of 4 MiB at most;
//   - every offset and reference inside its table and the file; a reference to an object being read (a cycle) is
//     refused; at most 500 000 values decoded in all (a DAG whose shared branches would explode is refused);
//   - a dictionary key that is not a string, a UID (NSKeyedArchiver), an integer of 16 bytes, an unknown marker are
//     refused; a null (0x00) or fill (0x0F) object is refused as a value.
// readAnyPlist: a binary property list here, an XML one by the strict reader of the commands (apple/commands/plist).
// Pure (no import of the server): the unit tests load it alone.
// =============================================================================

export const BPLIST_MAX_OBJECTS = 100_000;
export const BPLIST_MAX_DEPTH = 32;
export const BPLIST_MAX_BYTES = 4 * 1024 * 1024;
export const BPLIST_MAX_VALUES = 500_000;

const MAGIC = 'bplist00';
const TRAILER = 32;
/** Seconds between 1970-01-01 and 2001-01-01 (the epoch of a binary plist date). */
const APPLE_EPOCH_S = 978_307_200;

export class BplistError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BplistError';
  }
}

const fail = (message: string): never => { throw new BplistError(message); };

/** Does a buffer start like a binary property list? */
export function isBinaryPlist(buf: Buffer): boolean {
  return buf.length >= MAGIC.length && buf.toString('latin1', 0, MAGIC.length) === MAGIC;
}

function readUInt(buf: Buffer, at: number, size: number): number {
  if (size < 1 || size > 8 || at < 0 || at + size > buf.length) fail('integer past the end');
  let v = 0n;
  for (let i = 0; i < size; i++) v = (v << 8n) | BigInt(buf[at + i]);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) fail('offset out of range');
  return Number(v);
}

/** Reads a binary property list. Throws BplistError. */
export function parseBinaryPlist(buf: Buffer): PlistValue {
  if (!isBinaryPlist(buf)) fail('not a binary property list');
  if (buf.length < MAGIC.length + TRAILER + 1) fail('too small');
  const t = buf.length - TRAILER;
  const offsetSize = buf[t + 6];
  const refSize = buf[t + 7];
  const numObjects = readUInt(buf, t + 8, 8);
  const top = readUInt(buf, t + 16, 8);
  const tableAt = readUInt(buf, t + 24, 8);
  if (offsetSize < 1 || offsetSize > 8 || refSize < 1 || refSize > 8) fail('invalid trailer');
  if (numObjects < 1 || numObjects > BPLIST_MAX_OBJECTS) fail('object count out of bounds');
  if (top >= numObjects) fail('top object out of range');
  if (tableAt < MAGIC.length || tableAt + numObjects * offsetSize > t) fail('offset table out of the file');
  const offsetOf = (i: number): number => {
    const o = readUInt(buf, tableAt + i * offsetSize, offsetSize);
    if (o < MAGIC.length || o >= tableAt) fail('object offset out of range');
    return o;
  };
  const reading = new Set<number>();
  let decoded = 0;

  /** The length of an object: the low nibble, or the integer object that follows when it is 0xF. */
  const lengthAt = (at: number, nibble: number): { len: number; next: number } => {
    if (nibble !== 0xf) return { len: nibble, next: at + 1 };
    if (at + 1 >= tableAt) fail('length past the end');
    const m = buf[at + 1];
    if ((m & 0xf0) !== 0x10) fail('invalid length marker');
    const size = 1 << (m & 0x0f);
    if (size > 8) fail('length too large');
    return { len: readUInt(buf, at + 2, size), next: at + 2 + size };
  };
  const refAt = (at: number): number => {
    const r = readUInt(buf, at, refSize);
    if (r >= numObjects) fail('reference out of range');
    return r;
  };
  const span = (at: number, len: number): void => {
    if (len > BPLIST_MAX_BYTES) fail('string or data too large');
    if (at + len > tableAt) fail('object past the end');
  };

  const value = (index: number, depth: number): PlistValue => {
    if (depth > BPLIST_MAX_DEPTH) fail('nested too deeply');
    if (++decoded > BPLIST_MAX_VALUES) fail('too many values');
    if (reading.has(index)) fail('reference cycle');
    const at = offsetOf(index);
    const marker = buf[at];
    const high = marker >> 4;
    const low = marker & 0x0f;
    switch (high) {
      case 0x0:
        if (marker === 0x08) return false;
        if (marker === 0x09) return true;
        return fail('unsupported object (null or fill)');
      case 0x1: {
        const size = 1 << low;
        if (size > 8) return fail('integers of 16 bytes are not read');
        if (at + 1 + size > tableAt) fail('integer past the end');
        if (size === 8) {
          const v = buf.readBigInt64BE(at + 1);
          return v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
        }
        return readUInt(buf, at + 1, size);
      }
      case 0x2: {
        if (low === 2) { if (at + 5 > tableAt) fail('real past the end'); return new PlistReal(buf.readFloatBE(at + 1)); }
        if (low === 3) { if (at + 9 > tableAt) fail('real past the end'); return new PlistReal(buf.readDoubleBE(at + 1)); }
        return fail('invalid real');
      }
      case 0x3: {
        if (marker !== 0x33 || at + 9 > tableAt) return fail('invalid date');
        const ms = (buf.readDoubleBE(at + 1) + APPLE_EPOCH_S) * 1000;
        const d = new Date(ms);
        if (!Number.isFinite(ms) || Number.isNaN(d.getTime())) return fail('invalid date');
        return new PlistDate(d);
      }
      case 0x4: {
        const { len, next } = lengthAt(at, low);
        span(next, len);
        return new PlistData(Buffer.from(buf.subarray(next, next + len)));
      }
      case 0x5: {
        const { len, next } = lengthAt(at, low);
        span(next, len);
        return buf.toString('latin1', next, next + len);
      }
      case 0x6: {
        const { len, next } = lengthAt(at, low);
        span(next, len * 2);
        // UTF-16 big-endian: swapped to little-endian for the decoder.
        const le = Buffer.from(buf.subarray(next, next + len * 2));
        le.swap16();
        return le.toString('utf16le');
      }
      case 0x8:
        return fail('UID objects are not read');
      case 0xa:
      case 0xc: {
        const { len, next } = lengthAt(at, low);
        if (len > numObjects || next + len * refSize > tableAt) fail('array past the end');
        reading.add(index);
        const out: PlistValue[] = [];
        for (let i = 0; i < len; i++) out.push(value(refAt(next + i * refSize), depth + 1));
        reading.delete(index);
        return out;
      }
      case 0xd: {
        const { len, next } = lengthAt(at, low);
        if (len > numObjects || next + 2 * len * refSize > tableAt) fail('dictionary past the end');
        reading.add(index);
        const out: PlistDict = Object.create(null) as PlistDict;
        for (let i = 0; i < len; i++) {
          const k = value(refAt(next + i * refSize), depth + 1);
          if (typeof k !== 'string') fail('dictionary key is not a string');
          out[k as string] = value(refAt(next + (len + i) * refSize), depth + 1);
        }
        reading.delete(index);
        return { ...out };
      }
      default:
        return fail('unknown object marker');
    }
  };

  return value(top, 0);
}

/** A property list, binary or XML (strict reader of the commands). Throws BplistError or PlistError. */
export function readAnyPlist(buf: Buffer): PlistValue {
  if (isBinaryPlist(buf)) return parseBinaryPlist(buf);
  const text = buf.toString('utf8');
  if (!looksLikeXmlPlist(text)) fail('neither a binary nor an XML property list');
  return parsePlist(text);
}
