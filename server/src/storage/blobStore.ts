import { createHash, randomUUID } from 'node:crypto';
import { createReadStream, createWriteStream, type ReadStream } from 'node:fs';
import { mkdir, readdir, rename, stat, unlink, utimes } from 'node:fs/promises';
import path from 'node:path';
import type { Readable } from 'node:stream';
import { config } from '../config';
import { AppError } from '../middleware/errorHandler';

// =============================================================================
// The content-addressed store of the files the server keeps for a tenant (P0-7 §3 M3, coordination §2): the IPA of
// an internal app first, any later file kind of the apps too. One file per content and tenant:
//   <CUSTOM_DIR>/app-files/<tenantId>/<sha256>.<ext>   (file 0640, folders 0750, created when needed)
// An upload is read as a stream (never the file in memory) into a temporary file of the same folder (same volume),
// its SHA-256 computed on the way; beyond the bound of a file or what the tenant's quota leaves, the reception stops
// (413 payloadTooLarge); then the temporary file is renamed atomically to its content name, or dropped when that
// content is stored already (the stored one is kept). The tenant's usage is what its folder holds (an unpublished
// upload counts until the collection removes it). Reads by range for the downloads (T6), deletion, and the listing of
// the files no row names any more for the collection (files-gc, after 7 days). Never a byte of a file in a log.
// The model: legacyAgent/files.ts receiveFile and legacyAgent/packages.ts receiveApk.
// Bound of the quota: two uploads of the same tenant received at the same time are each checked against the usage
// read before them (the quota can be exceeded by one file at most, never by a stream without end).
// =============================================================================

const SHA_RE = /^[0-9a-f]{64}$/;
const EXT_RE = /^[a-z0-9]{1,8}$/;
const STORED_RE = /^([0-9a-f]{64})\.([a-z0-9]{1,8})$/;
const TMP_PREFIX = '.upload-';
const FILE_MODE = 0o640;
const DIR_MODE = 0o750;

/** The root of the store (CUSTOM_DIR/app-files). */
export function blobRoot(): string {
  return path.resolve(config.customDir, 'app-files');
}

/** The folder of a tenant. */
export function tenantBlobDir(tenantId: number): string {
  if (!Number.isSafeInteger(tenantId) || tenantId <= 0) throw new Error('blobStore: tenant');
  return path.join(blobRoot(), String(tenantId));
}

/** The path of a stored file (its content name). */
export function blobPath(tenantId: number, sha256: string, ext: string): string {
  if (!SHA_RE.test(sha256)) throw new Error('blobStore: sha256');
  if (!EXT_RE.test(ext)) throw new Error('blobStore: extension');
  return path.join(tenantBlobDir(tenantId), `${sha256}.${ext}`);
}

/** The size of a stored file, or null when there is none. */
export async function blobSize(tenantId: number, sha256: string, ext: string): Promise<number | null> {
  return stat(blobPath(tenantId, sha256, ext)).then((s) => (s.isFile() ? s.size : null)).catch(() => null);
}

export interface ReceiveOptions {
  tenantId: number;
  /** The extension of the stored file ('ipa'). */
  ext: string;
  /** The bound of one file. */
  maxBytes: number;
  /** The tenant's quota and what it uses already (usage()). */
  quotaBytes: number;
  usedBytes: number;
  /** The length the client declared (Content-Length), when known: refused before a byte is read when beyond. */
  declaredBytes?: number | null;
}

export interface ReceivedBlob {
  sha256: string;
  size: number;
  /** The same content was stored already (the stored file kept, the upload dropped). */
  reused: boolean;
}

/** The 413 of an upload beyond a bound: 'file' (the bound of one file) or 'quota' (what the tenant's quota leaves). */
function tooLarge(limit: 'file' | 'quota', bytes: number): AppError {
  return new AppError(413, limit === 'file' ? 'The file is larger than the bound of one file' : 'The file does not fit in the quota of the tenant',
    'payloadTooLarge', { limit, maxBytes: Math.max(0, bytes) });
}

/**
 * Receives a stream (the raw body of a request) into the tenant's store: SHA-256 and size computed here, the bound of
 * a file and what the quota leaves enforced while reading (413 payloadTooLarge), atomic rename to the content name.
 * The source is destroyed when the reception stops early.
 */
export async function receiveStream(src: Readable, o: ReceiveOptions): Promise<ReceivedBlob> {
  if (!EXT_RE.test(o.ext)) throw new Error('blobStore: extension');
  const left = Math.max(0, o.quotaBytes - o.usedBytes);
  const limit = Math.min(o.maxBytes, left);
  const which: 'file' | 'quota' = o.maxBytes <= left ? 'file' : 'quota';
  const declared = Number(o.declaredBytes ?? NaN);
  if (Number.isFinite(declared) && declared > limit) {
    src.resume();
    throw tooLarge(which, limit);
  }
  const dir = tenantBlobDir(o.tenantId);
  await mkdir(dir, { recursive: true, mode: DIR_MODE });
  const tmp = path.join(dir, `${TMP_PREFIX}${randomUUID()}`);
  const hash = createHash('sha256');
  let size = 0;
  try {
    await new Promise<void>((resolve, reject) => {
      const out = createWriteStream(tmp, { flags: 'wx', mode: FILE_MODE });
      let failed = false;
      const fail = (err: Error): void => {
        if (failed) return;
        failed = true;
        src.unpipe(out);
        out.destroy();
        reject(err);
      };
      src.on('data', (chunk: Buffer) => {
        if (failed) return;
        size += chunk.length;
        hash.update(chunk);
        if (size > limit) { fail(tooLarge(which, limit)); src.destroy(); }
      });
      src.on('error', fail);
      src.on('aborted', () => fail(new AppError(400, 'The upload was interrupted', 'invalidRequest')));
      out.on('error', fail);
      out.on('finish', () => { if (!failed) resolve(); });
      src.pipe(out);
    });
    if (size === 0) throw new AppError(400, 'Empty upload', 'invalidRequest');
    const sha256 = hash.digest('hex');
    const final = path.join(dir, `${sha256}.${o.ext}`);
    const exists = await stat(final).then((s) => s.isFile() && s.size === size).catch(() => false);
    if (exists) {
      await unlink(tmp).catch(() => undefined);
      // Received again: its age starts again, so that the collection (files-gc, 7 days) leaves it to the version to come.
      const now = new Date();
      await utimes(final, now, now).catch(() => undefined);
      return { sha256, size, reused: true };
    }
    await rename(tmp, final);
    return { sha256, size, reused: false };
  } catch (err) {
    await unlink(tmp).catch(() => undefined);
    throw err;
  }
}

export interface BlobRange {
  /** First byte (inclusive). */
  start: number;
  /** Last byte (inclusive). */
  end: number;
}

export interface OpenedBlob {
  stream: ReadStream;
  /** The size of the whole file. */
  size: number;
  start: number;
  end: number;
}

/**
 * A stored file, whole or by range (the downloads of the devices, T6). null: no such file. A range outside the file
 * throws RangeError (the caller answers 416).
 */
export async function openRange(tenantId: number, sha256: string, ext: string, range?: BlobRange | null): Promise<OpenedBlob | null> {
  const file = blobPath(tenantId, sha256, ext);
  const size = await stat(file).then((s) => (s.isFile() ? s.size : null)).catch(() => null);
  if (size === null) return null;
  let start = 0;
  let end = size - 1;
  if (range) {
    if (!Number.isSafeInteger(range.start) || !Number.isSafeInteger(range.end) || range.start < 0 || range.start > range.end || range.start >= size) {
      throw new RangeError('range outside the file');
    }
    start = range.start;
    end = Math.min(range.end, size - 1);
  }
  return { stream: createReadStream(file, { start, end }), size, start, end };
}

/** Deletes a stored file (nothing when there is none). */
export async function remove(tenantId: number, sha256: string, ext: string): Promise<void> {
  await unlink(blobPath(tenantId, sha256, ext)).catch((err: NodeJS.ErrnoException) => {
    if (err.code !== 'ENOENT') throw err;
  });
}

interface DirEntry { name: string; size: number; mtime: Date }

async function entriesOf(tenantId: number): Promise<DirEntry[]> {
  const dir = tenantBlobDir(tenantId);
  const names = await readdir(dir).catch((err: NodeJS.ErrnoException) => {
    if (err.code === 'ENOENT') return [] as string[];
    throw err;
  });
  const out: DirEntry[] = [];
  for (const name of names) {
    const s = await stat(path.join(dir, name)).catch(() => null);
    if (s?.isFile()) out.push({ name, size: s.size, mtime: s.mtime });
  }
  return out;
}

/** The bytes the tenant's store holds (stored files and uploads being received). */
export async function usage(tenantId: number): Promise<number> {
  return (await entriesOf(tenantId)).reduce((n, e) => n + e.size, 0);
}

export interface OrphanBlob {
  /** null: a temporary file left by an interrupted upload. */
  sha256: string | null;
  ext: string | null;
  name: string;
  size: number;
  mtime: Date;
}

/**
 * The files of a tenant no row names (`referenced`: the SHA-256 still named, by a version or anything else) and older
 * than `olderThan`, with the temporary files of interrupted uploads older than it: what the collection removes.
 */
export async function listOrphans(tenantId: number, referenced: ReadonlySet<string>, olderThan: Date): Promise<OrphanBlob[]> {
  const out: OrphanBlob[] = [];
  for (const e of await entriesOf(tenantId)) {
    if (e.mtime >= olderThan) continue;
    const m = STORED_RE.exec(e.name);
    if (m) {
      if (!referenced.has(m[1])) out.push({ sha256: m[1], ext: m[2], name: e.name, size: e.size, mtime: e.mtime });
    } else if (e.name.startsWith(TMP_PREFIX)) {
      out.push({ sha256: null, ext: null, name: e.name, size: e.size, mtime: e.mtime });
    }
  }
  return out;
}

/** Deletes a file listed by listOrphans (a stored file or a temporary one). */
export async function removeOrphan(tenantId: number, o: Pick<OrphanBlob, 'name'>): Promise<void> {
  if (!STORED_RE.test(o.name) && !(o.name.startsWith(TMP_PREFIX) && !o.name.includes('/') && !o.name.includes('\\'))) {
    throw new Error('blobStore: not a file of the store');
  }
  await unlink(path.join(tenantBlobDir(tenantId), o.name)).catch((err: NodeJS.ErrnoException) => {
    if (err.code !== 'ENOENT') throw err;
  });
}
