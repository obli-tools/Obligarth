import { serializePlist } from '../../../apple/commands/plist';

// The pure part of the delivery of an internal app (download.ts): the manifest iOS reads, the Range header of an IPA
// download. No database: the unit tests load it alone.

/** A version of an internal app as the delivery reads it. */
export interface InternalVersion {
  id: number;
  uuid: string;
  appId: number;
  state: 'uploaded' | 'published' | 'withdrawn';
  sha256: string;
  sizeBytes: number;
  bundleVersion: string;
  shortVersion: string | null;
  identifier: string;
  name: string;
}

/** The manifest of a version (the XML plist iOS reads): the IPA's signed URL, its bundle identifier, version, title. */
export function manifestPlist(version: Pick<InternalVersion, 'identifier' | 'bundleVersion' | 'name'>, ipaUrl: string): string {
  return serializePlist({
    items: [{
      assets: [{ kind: 'software-package', url: ipaUrl }],
      metadata: { 'bundle-identifier': version.identifier, 'bundle-version': version.bundleVersion, kind: 'software', title: version.name },
    }],
  });
}

/** What a Range header asks of a file of `size` bytes: one range (inclusive bounds), none (the whole file: no header,
 *  another unit, several ranges or a malformed one, which RFC 9110 lets the server ignore), or a range outside the
 *  file (416). */
export type ByteRangeAsk = { kind: 'none' } | { kind: 'range'; start: number; end: number } | { kind: 'unsatisfiable' };

export function parseByteRange(header: unknown, size: number): ByteRangeAsk {
  if (typeof header !== 'string' || header.length > 200) return { kind: 'none' };
  const m = /^bytes=(\d{0,16})-(\d{0,16})$/.exec(header.trim());
  if (!m || (m[1] === '' && m[2] === '')) return { kind: 'none' };
  if (m[1] === '') {
    // The last n bytes.
    const n = Number(m[2]);
    if (!Number.isSafeInteger(n) || n <= 0 || size <= 0) return { kind: 'unsatisfiable' };
    return { kind: 'range', start: Math.max(0, size - n), end: size - 1 };
  }
  const start = Number(m[1]);
  const end = m[2] === '' ? size - 1 : Number(m[2]);
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end)) return { kind: 'none' };
  if (start >= size) return { kind: 'unsatisfiable' };
  if (end < start) return { kind: 'none' };
  return { kind: 'range', start, end: Math.min(end, size - 1) };
}
