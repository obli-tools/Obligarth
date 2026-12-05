import { open, type FileHandle } from 'node:fs/promises';
import { crc32, inflateRawSync } from 'node:zlib';

// =============================================================================
// A bounded ZIP reader for the internal apps (P0-7 §4.3, D12: no dependency): an IPA is a ZIP archive whose few
// entries the server reads (Payload/<X>.app/Info.plist, embedded.mobileprovision). Reads by position in the file
// (fs/promises open + read), never the archive in memory:
//   EOCD (comment 64 KiB at most; it must end the file exactly) → ZIP64 when a field says so (locator, then EOCD64)
//   → central directory (32 MiB at most, 500 000 entries at most) → one entry: its local header, its bytes,
//   stored (method 0) or deflated (method 8, zlib.inflateRawSync with maxOutputLength), CRC-32 checked.
// Hostile archives: a name holding '..', starting with '/' or holding a NUL or a backslash is ignored (never
// listed, never read); an entry larger than the bound once inflated (4 MiB by default) or whose declared ratio is
// beyond 1000 is refused (a bomb), as is one that inflates to another size than it declares; an encrypted entry,
// another method, two entries of the same name, a field past its container are refused. Same style as
// legacyAgent/apkManifest.ts. Pure (no import of the server): the unit tests load it alone.
// =============================================================================

const EOCD_MAGIC = 0x06054b50;
const EOCD_SIZE = 22;
const MAX_COMMENT = 0xffff;
const EOCD64_LOCATOR_MAGIC = 0x07064b50;
const EOCD64_LOCATOR_SIZE = 20;
const EOCD64_MAGIC = 0x06064b50;
const EOCD64_MIN_SIZE = 56;
const CD_MAGIC = 0x02014b50;
const CD_HEADER = 46;
const LOCAL_MAGIC = 0x04034b50;
const LOCAL_HEADER = 30;
const ZIP64_EXTRA = 0x0001;
const U16_MAX = 0xffff;
const U32_MAX = 0xffffffff;

/** A central directory larger than this is refused (an IPA of 2 GiB has a few MiB at most). */
export const MAX_CENTRAL_DIRECTORY = 32 * 1024 * 1024;
/** More entries than this are refused. */
export const MAX_ENTRIES = 500_000;
/** The default bound of an entry read (inflated). */
export const DEFAULT_ENTRY_MAX = 4 * 1024 * 1024;
/** Beyond this ratio of inflated to compressed size, an entry is a bomb. */
export const MAX_RATIO = 1000;

export type ZipErrorCode = 'not_zip' | 'malformed' | 'too_large' | 'bomb' | 'unsupported' | 'encrypted' | 'not_found' | 'duplicate';

export class ZipError extends Error {
  readonly code: ZipErrorCode;
  constructor(code: ZipErrorCode, message: string) {
    super(message);
    this.name = 'ZipError';
    this.code = code;
  }
}

const fail = (code: ZipErrorCode, message: string): never => { throw new ZipError(code, message); };

export interface ZipEntry {
  name: string;
  method: number;
  flags: number;
  compressedSize: number;
  size: number;
  crc32: number;
  /** Offset of the local header. */
  localOffset: number;
}

interface Reader { size: number; read(position: number, length: number): Promise<Buffer> }

function readerOf(fh: FileHandle, size: number): Reader {
  return {
    size,
    async read(position: number, length: number): Promise<Buffer> {
      if (position < 0 || length < 0 || position + length > size) fail('malformed', 'read past the end of the file');
      const buf = Buffer.alloc(length);
      let done = 0;
      while (done < length) {
        const { bytesRead } = await fh.read(buf, done, length - done, position + done);
        if (bytesRead === 0) fail('malformed', 'the file ended early');
        done += bytesRead;
      }
      return buf;
    },
  };
}

/** A 64-bit little-endian value that must be a safe integer. */
function u64(b: Buffer, at: number): number {
  const v = b.readBigUInt64LE(at);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) fail('malformed', '64-bit field out of range');
  return Number(v);
}

/** Is a name one the reader ignores (path traversal, absolute, NUL, backslash)? */
export function unsafeEntryName(name: string): boolean {
  return name.length === 0 || name.includes('..') || name.startsWith('/') || name.includes('\0') || name.includes('\\');
}

interface Directory { offset: number; size: number; count: number }

async function directoryOf(r: Reader): Promise<Directory> {
  if (r.size < EOCD_SIZE) fail('not_zip', 'too small for a ZIP archive');
  const span = Math.min(r.size, EOCD_SIZE + MAX_COMMENT);
  const tailAt = r.size - span;
  const tail = await r.read(tailAt, span);
  let at = -1;
  for (let i = tail.length - EOCD_SIZE; i >= 0; i--) {
    if (tail.readUInt32LE(i) !== EOCD_MAGIC) continue;
    // The comment must end the file exactly: a magic inside the comment or the data is skipped.
    if (tail.readUInt16LE(i + 20) === tail.length - i - EOCD_SIZE) { at = i; break; }
  }
  if (at < 0) return fail('not_zip', 'no end of central directory');
  const eocd = tail.subarray(at, at + EOCD_SIZE);
  if (eocd.readUInt16LE(4) !== 0 || eocd.readUInt16LE(6) !== 0) fail('unsupported', 'multi-disk archives are refused');
  let count = eocd.readUInt16LE(10);
  let size = eocd.readUInt32LE(12);
  let offset = eocd.readUInt32LE(16);
  if (count === U16_MAX || size === U32_MAX || offset === U32_MAX) {
    // ZIP64: the locator right before the EOCD gives the EOCD64.
    const eocdPos = tailAt + at;
    if (eocdPos < EOCD64_LOCATOR_SIZE) fail('malformed', 'ZIP64 locator missing');
    const loc = await r.read(eocdPos - EOCD64_LOCATOR_SIZE, EOCD64_LOCATOR_SIZE);
    if (loc.readUInt32LE(0) !== EOCD64_LOCATOR_MAGIC) fail('malformed', 'ZIP64 locator missing');
    if (loc.readUInt32LE(4) !== 0 || loc.readUInt32LE(16) > 1) fail('unsupported', 'multi-disk archives are refused');
    const e64At = u64(loc, 8);
    if (e64At + EOCD64_MIN_SIZE > eocdPos - EOCD64_LOCATOR_SIZE) fail('malformed', 'ZIP64 end of central directory past its locator');
    const e64 = await r.read(e64At, EOCD64_MIN_SIZE);
    if (e64.readUInt32LE(0) !== EOCD64_MAGIC) fail('malformed', 'malformed ZIP64 end of central directory');
    count = u64(e64, 32);
    size = u64(e64, 40);
    offset = u64(e64, 48);
  }
  if (size > MAX_CENTRAL_DIRECTORY) fail('too_large', 'central directory too large');
  if (count > MAX_ENTRIES) fail('too_large', 'too many entries');
  if (offset + size > r.size) fail('malformed', 'central directory past the end');
  return { offset, size, count };
}

/** The ZIP64 extended information of an entry: only the fields whose 32-bit value is saturated, in this order. */
function zip64Fields(extra: Buffer, e: { size: number; compressedSize: number; localOffset: number }): void {
  let at = 0;
  while (at + 4 <= extra.length) {
    const id = extra.readUInt16LE(at);
    const len = extra.readUInt16LE(at + 2);
    const end = at + 4 + len;
    if (end > extra.length) fail('malformed', 'extra field past its end');
    if (id === ZIP64_EXTRA) {
      let p = at + 4;
      const take = (): number => {
        if (p + 8 > end) fail('malformed', 'short ZIP64 extra field');
        const v = u64(extra, p);
        p += 8;
        return v;
      };
      if (e.size === U32_MAX) e.size = take();
      if (e.compressedSize === U32_MAX) e.compressedSize = take();
      if (e.localOffset === U32_MAX) e.localOffset = take();
      return;
    }
    at = end;
  }
}

function parseDirectory(cd: Buffer, expected: number): ZipEntry[] {
  const out: ZipEntry[] = [];
  let at = 0;
  let seen = 0;
  while (at < cd.length) {
    if (at + CD_HEADER > cd.length || cd.readUInt32LE(at) !== CD_MAGIC) fail('malformed', 'malformed central directory');
    const nameLen = cd.readUInt16LE(at + 28);
    const extraLen = cd.readUInt16LE(at + 30);
    const commentLen = cd.readUInt16LE(at + 32);
    const end = at + CD_HEADER + nameLen + extraLen + commentLen;
    if (end > cd.length) fail('malformed', 'central directory entry past its end');
    if (++seen > MAX_ENTRIES) fail('too_large', 'too many entries');
    const name = cd.toString('utf8', at + CD_HEADER, at + CD_HEADER + nameLen);
    const e: ZipEntry = {
      name, flags: cd.readUInt16LE(at + 8), method: cd.readUInt16LE(at + 10), crc32: cd.readUInt32LE(at + 16),
      compressedSize: cd.readUInt32LE(at + 20), size: cd.readUInt32LE(at + 24), localOffset: cd.readUInt32LE(at + 42),
    };
    if (e.size === U32_MAX || e.compressedSize === U32_MAX || e.localOffset === U32_MAX) {
      zip64Fields(cd.subarray(at + CD_HEADER + nameLen, at + CD_HEADER + nameLen + extraLen), e);
    }
    if (!unsafeEntryName(name)) out.push(e);
    at = end;
  }
  if (expected !== seen) fail('malformed', 'the central directory does not hold the entries its end announces');
  return out;
}

/** An open archive: its entries (safe names only), read one at a time. Close it. */
export class ZipArchive {
  readonly entries: readonly ZipEntry[];
  private readonly fh: FileHandle;
  private readonly reader: Reader;
  private readonly byName: Map<string, ZipEntry | null>;

  private constructor(fh: FileHandle, reader: Reader, entries: ZipEntry[]) {
    this.fh = fh;
    this.reader = reader;
    this.entries = Object.freeze(entries);
    this.byName = new Map();
    // A name present twice is ambiguous: kept as null (refused when read).
    for (const e of entries) this.byName.set(e.name, this.byName.has(e.name) ? null : e);
  }

  static async open(file: string): Promise<ZipArchive> {
    const fh = await open(file, 'r');
    try {
      const st = await fh.stat();
      const reader = readerOf(fh, st.size);
      const dir = await directoryOf(reader);
      const cd = await reader.read(dir.offset, dir.size);
      return new ZipArchive(fh, reader, bounded(() => parseDirectory(cd, dir.count)));
    } catch (err) {
      await fh.close().catch(() => undefined);
      throw err;
    }
  }

  /** The entry of a name; null when absent; throws 'duplicate' when the name is present twice. */
  entry(name: string): ZipEntry | null {
    if (!this.byName.has(name)) return null;
    const e = this.byName.get(name);
    if (!e) return fail('duplicate', `two entries named ${name.slice(0, 200)}`);
    return e;
  }

  /** The bytes of an entry, inflated, `maxBytes` at most (a bomb refused). */
  async read(nameOrEntry: string | ZipEntry, maxBytes: number = DEFAULT_ENTRY_MAX): Promise<Buffer> {
    const e = typeof nameOrEntry === 'string' ? this.entry(nameOrEntry) : nameOrEntry;
    if (!e) return fail('not_found', 'no such entry');
    if ((e.flags & 0x1) !== 0) fail('encrypted', 'encrypted entry');
    if (e.method !== 0 && e.method !== 8) fail('unsupported', `unsupported compression method ${e.method}`);
    if (e.size > maxBytes) fail('bomb', 'entry larger than its bound');
    if (e.compressedSize > maxBytes) fail('too_large', 'entry larger than its bound');
    if (e.method === 8 && e.size > 0 && e.size / Math.max(1, e.compressedSize) > MAX_RATIO) fail('bomb', 'compression ratio beyond the bound');
    if (e.method === 0 && e.size !== e.compressedSize) fail('malformed', 'stored entry with two sizes');
    if (e.localOffset + LOCAL_HEADER > this.reader.size) fail('malformed', 'local header past the end');
    const local = await this.reader.read(e.localOffset, LOCAL_HEADER);
    if (local.readUInt32LE(0) !== LOCAL_MAGIC) fail('malformed', 'malformed local header');
    const dataAt = e.localOffset + LOCAL_HEADER + local.readUInt16LE(26) + local.readUInt16LE(28);
    if (dataAt + e.compressedSize > this.reader.size) fail('malformed', 'entry data past the end');
    const raw = await this.reader.read(dataAt, e.compressedSize);
    let out: Buffer;
    if (e.method === 0) out = raw;
    else {
      try {
        out = inflateRawSync(raw, { maxOutputLength: maxBytes });
      } catch (err) {
        if ((err as { code?: string }).code === 'ERR_BUFFER_TOO_LARGE' || err instanceof RangeError) return fail('bomb', 'entry inflates beyond its bound');
        return fail('malformed', 'the entry does not inflate');
      }
    }
    if (out.length !== e.size) fail('bomb', 'the entry inflates to another size than it declares');
    if ((crc32(out) >>> 0) !== (e.crc32 >>> 0)) fail('malformed', 'CRC-32 mismatch');
    return out;
  }

  async close(): Promise<void> {
    await this.fh.close().catch(() => undefined);
  }
}

/** Runs a parse of a buffer: a read past its end (RangeError) is a malformed archive. */
function bounded<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof RangeError) return fail('malformed', 'malformed (read past a bound)');
    throw err;
  }
}

/** Runs `fn` on an open archive, closed afterwards. */
export async function withZip<T>(file: string, fn: (zip: ZipArchive) => Promise<T>): Promise<T> {
  const zip = await ZipArchive.open(file);
  try {
    return await fn(zip);
  } finally {
    await zip.close();
  }
}

/** The entries of an archive (safe names only). */
export async function listEntries(file: string): Promise<ZipEntry[]> {
  return withZip(file, async (zip) => [...zip.entries]);
}

/** The bytes of one entry of an archive, inflated, `maxBytes` at most. */
export async function readEntry(file: string, name: string, maxBytes: number = DEFAULT_ENTRY_MAX): Promise<Buffer> {
  return withZip(file, (zip) => zip.read(name, maxBytes));
}
