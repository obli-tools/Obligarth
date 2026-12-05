import type { LookupFunction } from 'net';
import { Agent, fetch as undiciFetch } from 'undici';
import { assertNotifyTarget } from './ssrfGuard';

// =============================================================================
// Outbound HTTP client of the brain towards a public API (P0-7 T2: the App Store metadata providers).
// Common extract, completed by P0-8 T2 (the GDMF catalog of Apple OS releases) with two opt-in options:
//   - `ca`: a pinned certificate authority, the only root the TLS connection accepts (no other chain, the default
//     store not consulted); absent: the default store, as before;
//   - `circuit`: a minimal circuit breaker per host (after `failures` consecutive network or timeout errors, the host
//     is refused without any network access for `openMs`); absent: no breaker, as before.
// The rest:
//   - GET only, JSON answers;
//   - HTTPS only, the host checked against the caller's allow-list (refused before any network access);
//   - the existing SSRF guard (ssrfGuard.ts assertNotifyTarget, policy 'public'): the name resolved once, every
//     address screened (loopback, private, link-local, reserved ranges refused), the connection pinned to those
//     addresses (no second resolution: DNS rebinding);
//   - no redirect followed (a 3xx is returned as its status, its body discarded);
//   - the body read as a stream and given up beyond maxBytes (1 MiB by default), the whole call bounded by
//     timeoutMs (5 s by default);
//   - Retry-After (seconds or an HTTP date) returned in milliseconds.
// The laboratory switch `lab` (a local fake provider of the test bench, never in production: the caller only sets
// it for the base URL of APP_STORE_METADATA_LAB_BASE_URL at the stage lab) admits http and the loopback, still
// checked against allowedHosts.
// =============================================================================

export const OUTBOUND_DEFAULT_TIMEOUT_MS = 5_000;
export const OUTBOUND_DEFAULT_MAX_BYTES = 1024 * 1024;

export type OutboundErrorKind = 'invalidUrl' | 'insecure' | 'hostRefused' | 'ssrf' | 'timeout' | 'tooLarge' | 'network' | 'badJson'
  | 'circuitOpen';

export class OutboundError extends Error {
  readonly kind: OutboundErrorKind;
  /** The code of the underlying error when known (a TLS refusal: SELF_SIGNED_CERT_IN_CHAIN, UNABLE_TO_VERIFY_LEAF_SIGNATURE ...). */
  readonly code: string | null;
  constructor(kind: OutboundErrorKind, message: string, code: string | null = null) {
    super(message);
    this.kind = kind;
    this.code = code;
    this.name = 'OutboundError';
  }
}

/** The code of an error or of its causes (undici wraps the socket error in `cause`). */
function causeCode(err: unknown): string | null {
  let e: unknown = err;
  for (let depth = 0; e && depth < 4; depth++) {
    const code = (e as { code?: unknown }).code;
    if (typeof code === 'string' && /^[A-Z0-9_]{1,64}$/.test(code)) return code;
    e = (e as { cause?: unknown }).cause;
  }
  return null;
}

// ── Circuit breaker (opt-in, per host, in memory) ──────────────────────────────────────────────────────────────────
const circuits = new Map<string, { failures: number; openUntil: number }>();

/** Unit tests and the bench: forget the state of every breaker. */
export function resetOutboundCircuitsForTests(): void {
  circuits.clear();
}

export function isOutboundError(err: unknown): err is OutboundError {
  return err instanceof OutboundError;
}

/** The answer of a transport: its status, a header reader and its body (a stream of bytes, or none). */
export interface OutboundResponse {
  status: number;
  header(name: string): string | null;
  body: AsyncIterable<Uint8Array> | null;
  /** Gives the body up (beyond maxBytes, a redirect, an error). */
  cancel(): Promise<void>;
}

/** How a request reaches the network: replaced by the unit tests (a fake undici), never in production. */
export interface OutboundTransport {
  /** The addresses the connection is pinned to, screened by the SSRF guard (throws when refused). */
  resolve(url: URL): Promise<Array<{ address: string; family: number }>>;
  get(url: URL, init: { headers: Record<string, string>; signal: AbortSignal; addresses: Array<{ address: string; family: number }> | null; ca?: string | Buffer }): Promise<OutboundResponse>;
}

export const undiciTransport: OutboundTransport = {
  async resolve(url) {
    return (await assertNotifyTarget(url.toString(), 'public')).addresses;
  },
  async get(url, init) {
    const addresses = init.addresses;
    const pinned: LookupFunction | undefined = addresses && addresses.length
      ? (_host, options, callback) => {
        if (options?.all) callback(null, addresses.map((a) => ({ address: a.address, family: a.family })));
        else callback(null, addresses[0].address, addresses[0].family);
      }
      : undefined;
    // A pinned authority replaces the default store: only a chain up to this root is accepted.
    const connect = { ...(pinned ? { lookup: pinned } : {}), ...(init.ca ? { ca: init.ca } : {}) };
    const dispatcher = new Agent(Object.keys(connect).length ? { connect } : {});
    let res: Awaited<ReturnType<typeof undiciFetch>>;
    try {
      res = await undiciFetch(url, { method: 'GET', headers: init.headers, redirect: 'manual', signal: init.signal, dispatcher });
    } catch (err) {
      await dispatcher.close().catch(() => undefined);
      throw err;
    }
    const body = res.body;
    const close = async (): Promise<void> => { await dispatcher.close().catch(() => undefined); };
    // No body: nothing will ever drain or cancel a stream, so the per-request agent is closed at once.
    if (!body) await close();
    return {
      status: res.status,
      header: (name) => res.headers.get(name),
      body: body ? (async function* stream() {
        try {
          for await (const chunk of body as unknown as AsyncIterable<Uint8Array>) yield chunk;
        } finally {
          await close();
        }
      })() : null,
      async cancel() {
        await body?.cancel().catch(() => undefined);
        await close();
      },
    };
  },
};

export interface OutboundGetOptions {
  /** The host names admitted (exact, lower case). Any other host is refused before the network. */
  allowedHosts: readonly string[];
  timeoutMs?: number;
  maxBytes?: number;
  headers?: Record<string, string>;
  /** Laboratory only (see above): http and the loopback admitted, no SSRF screening. */
  lab?: boolean;
  /** The pinned certificate authority (PEM): the only root accepted for the TLS connection. Absent: default store. */
  ca?: string | Buffer;
  /** Circuit breaker of the host (see above). Absent: none. */
  circuit?: { failures: number; openMs: number };
  /** Unit tests only. */
  transport?: OutboundTransport;
}

export interface OutboundJsonResult {
  status: number;
  /** The parsed body; null when empty, not JSON on an error status, or a redirect. */
  json: unknown;
  /** Retry-After in milliseconds (null when absent or unreadable). */
  retryAfterMs: number | null;
}

/** Retry-After (delta seconds or an HTTP date) in milliseconds, bounded to [0, 1 hour]; null when unreadable. */
export function parseRetryAfter(v: string | null | undefined, now = Date.now()): number | null {
  const s = (v ?? '').trim();
  if (!s) return null;
  if (/^[0-9]{1,9}$/.test(s)) return Math.min(Number(s) * 1000, 3_600_000);
  const at = Date.parse(s);
  if (!Number.isFinite(at)) return null;
  return Math.min(Math.max(at - now, 0), 3_600_000);
}

/** GET `rawUrl` and parse its JSON answer, under the rules above. Throws OutboundError. */
export async function outboundGetJson(rawUrl: string, o: OutboundGetOptions): Promise<OutboundJsonResult> {
  return guardedGet(rawUrl, o, async (url, transport) => {
    const r = await outboundGetBytesInner(url, { ...o, headers: { accept: 'application/json', ...(o.headers ?? {}) } }, transport);
    if (r.status >= 300 && r.status < 400) return { status: r.status, json: null, retryAfterMs: r.retryAfterMs };
    const text = r.body.toString('utf8');
    let json: unknown = null;
    if (text.trim()) {
      try {
        json = JSON.parse(text);
      } catch {
        if (r.status >= 200 && r.status < 300) throw new OutboundError('badJson', 'the answer is not JSON');
        json = null;
      }
    }
    return { status: r.status, json, retryAfterMs: r.retryAfterMs };
  });
}

export interface OutboundBytesResult {
  status: number;
  /** The body read (empty for a redirect, whose body is discarded). */
  body: Buffer;
  /** The Location of a redirect (never followed here), else null. */
  location: string | null;
  contentType: string | null;
  retryAfterMs: number | null;
}

/** GET `rawUrl` and read its answer as bytes, under the same rules (P0-3 T3: the NDES administration page). Throws
 *  OutboundError. */
export async function outboundGetBytes(rawUrl: string, o: OutboundGetOptions): Promise<OutboundBytesResult> {
  return guardedGet(rawUrl, o, (url, transport) => outboundGetBytesInner(url, o, transport));
}

/** The checks before the network (URL, scheme, credentials in the URL, allowed host) and the circuit breaker. */
async function guardedGet<T>(rawUrl: string, o: OutboundGetOptions, run: (url: URL, transport: OutboundTransport) => Promise<T>): Promise<T> {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new OutboundError('invalidUrl', 'invalid URL');
  }
  if (url.protocol !== 'https:' && !(o.lab && url.protocol === 'http:')) throw new OutboundError('insecure', `refused scheme ${url.protocol}`);
  if (url.username || url.password) throw new OutboundError('invalidUrl', 'credentials in the URL');
  const host = url.hostname.toLowerCase();
  if (!o.allowedHosts.map((h) => h.toLowerCase()).includes(host)) throw new OutboundError('hostRefused', `host not allowed: ${host}`);
  const transport = o.transport ?? undiciTransport;
  if (o.circuit) {
    const c = circuits.get(host);
    if (c && c.openUntil > Date.now()) throw new OutboundError('circuitOpen', `circuit open for ${host}`);
  }
  try {
    const out = await run(url, transport);
    if (o.circuit) circuits.delete(host);
    return out;
  } catch (err) {
    if (o.circuit && isOutboundError(err) && (err.kind === 'network' || err.kind === 'timeout')) {
      const c = circuits.get(host) ?? { failures: 0, openUntil: 0 };
      c.failures += 1;
      if (c.failures >= o.circuit.failures) {
        c.openUntil = Date.now() + o.circuit.openMs;
        c.failures = 0;
      }
      circuits.set(host, c);
    }
    throw err;
  }
}

async function outboundGetBytesInner(url: URL, o: OutboundGetOptions, transport: OutboundTransport): Promise<OutboundBytesResult> {
  const timeoutMs = o.timeoutMs ?? OUTBOUND_DEFAULT_TIMEOUT_MS;
  const maxBytes = o.maxBytes ?? OUTBOUND_DEFAULT_MAX_BYTES;
  const signal = AbortSignal.timeout(timeoutMs);
  const timedOut = (err: unknown): boolean => signal.aborted || (err as { name?: string })?.name === 'TimeoutError' || (err as { name?: string })?.name === 'AbortError';

  let addresses: Array<{ address: string; family: number }> | null = null;
  if (!o.lab) {
    try {
      addresses = await transport.resolve(url);
    } catch (err) {
      throw new OutboundError('ssrf', (err as Error)?.message ?? 'refused destination');
    }
  }
  let res: OutboundResponse;
  try {
    res = await transport.get(url, { headers: { ...(o.headers ?? {}) }, signal, addresses, ...(o.ca ? { ca: o.ca } : {}) });
  } catch (err) {
    if (timedOut(err)) throw new OutboundError('timeout', `no answer within ${timeoutMs} ms`);
    throw new OutboundError('network', (err as Error)?.message ?? 'network error', causeCode(err));
  }
  const retryAfterMs = parseRetryAfter(res.header('retry-after'));
  const contentType = res.header('content-type');
  if (res.status >= 300 && res.status < 400) {
    const location = res.header('location');
    await res.cancel();
    return { status: res.status, body: Buffer.alloc(0), location, contentType, retryAfterMs };
  }
  const declared = Number(res.header('content-length') ?? NaN);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.cancel();
    throw new OutboundError('tooLarge', `answer larger than ${maxBytes} bytes`);
  }
  const chunks: Buffer[] = [];
  let size = 0;
  if (res.body) {
    try {
      for await (const chunk of res.body) {
        size += chunk.byteLength;
        if (size > maxBytes) {
          await res.cancel();
          throw new OutboundError('tooLarge', `answer larger than ${maxBytes} bytes`);
        }
        chunks.push(Buffer.from(chunk));
      }
    } catch (err) {
      if (isOutboundError(err)) throw err;
      if (timedOut(err)) throw new OutboundError('timeout', `no answer within ${timeoutMs} ms`);
      throw new OutboundError('network', (err as Error)?.message ?? 'network error');
    }
  }
  return { status: res.status, body: Buffer.concat(chunks), location: null, contentType, retryAfterMs };
}
