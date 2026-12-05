import { readFileSync } from 'node:fs';
import { isOutboundError, outboundGetBytes, undiciTransport, type OutboundTransport } from '../../utils/outboundHttp';
import { assertPkiUrl, PkiUrlError, type AllowList, type Lookup } from './network';

// =============================================================================
// Client of the NDES administration page (mscep_admin) of an AD CS (P0-3 §4.3, decision P03-D5): one GET with Basic
// authentication over HTTPS only, 10 seconds at most, 256 KiB at most, through the brain's outbound client
// (utils/outboundHttp.ts: the name resolved once and pinned, no proxy). The addresses are screened by the PKI rule
// (network.ts: private ranges refused unless PKI_ALLOWED_PRIVATE_CIDRS lists them). A redirect is followed only on the
// same origin (scheme, host, port), twice at most (IIS adds the trailing slash); elsewhere: ndes_redirect.
// The page (UTF-16 on most servers, sometimes UTF-8) carries the one-time challenge in hexadecimal; its known refusals
// (cache full, no permission) are typed. The challenge and the password are never logged, never in an error.
// PKI_NDES_CA_FILE (optional): a PEM authority pinned as the only root of the NDES TLS connections (an AD CS whose
// web server certificate comes from the enterprise CA); unset: the default store.
// =============================================================================

export const NDES_TIMEOUT_MS = 10_000;
export const NDES_MAX_BYTES = 256 * 1024;
const MAX_REDIRECTS = 2;

export type NdesErrorCode = 'ndes_url_refused' | 'ndes_insecure' | 'ndes_unreachable' | 'ndes_timeout' | 'ndes_tls' | 'ndes_unauthorized'
  | 'ndes_forbidden' | 'ndes_cache_full' | 'ndes_redirect' | 'ndes_http_error' | 'ndes_too_large' | 'ndes_no_challenge';

export class NdesError extends Error {
  readonly code: NdesErrorCode;
  /** True when trying again later may succeed (network, timeout, cache full, server error). */
  readonly retryable: boolean;
  constructor(code: NdesErrorCode, message: string, retryable = false) {
    super(message);
    this.code = code;
    this.retryable = retryable;
    this.name = 'NdesError';
  }
}

export function isNdesError(err: unknown): err is NdesError {
  return err instanceof NdesError;
}

/** The text of the page: UTF-16 LE when it says so (BOM) or looks so (a NUL in every second byte), else UTF-8. */
export function decodeNdesPage(body: Buffer): string {
  if (body.length >= 2 && body[0] === 0xff && body[1] === 0xfe) return body.subarray(2).toString('utf16le');
  if (body.length >= 2 && body[0] === 0xfe && body[1] === 0xff) {
    const swapped = Buffer.from(body.subarray(2));
    swapped.swap16();
    return swapped.toString('utf16le');
  }
  if (body.length >= 4 && body[1] === 0 && body[3] === 0 && body[0] !== 0) return body.toString('utf16le');
  return body.toString('utf8');
}

const CHALLENGE_RES = [
  /challenge\s+password\s+is\s*:?\s*(?:<[^>]{0,40}>\s*)*([0-9A-Fa-f]{8,128})/i,
  /<B>\s*([0-9A-Fa-f]{16,128})\s*<\/B>/i,
];

/** The challenge of an administration page (upper-case hex), or an NdesError that says why there is none. */
export function parseNdesAdminPage(body: Buffer): string {
  const text = decodeNdesPage(body);
  if (/password\s+cache\s+is\s+full/i.test(text)) {
    throw new NdesError('ndes_cache_full', 'the NDES password cache is full: wait for its challenges to expire or raise its size', true);
  }
  if (/sufficient\s+permission|do\s+not\s+have\s+(the\s+)?permission|access\s+(is\s+)?denied/i.test(text)) {
    throw new NdesError('ndes_forbidden', 'the NDES account may not request challenges (enroll permission on the template)');
  }
  for (const re of CHALLENGE_RES) {
    const m = re.exec(text);
    if (m) return m[1].toUpperCase();
  }
  throw new NdesError('ndes_no_challenge', 'the NDES page carries no challenge');
}

export interface NdesFetchOptions {
  adminUrl: string;
  username: string;
  password: string;
  /** Tests: the transport (its resolution is replaced by the PKI screening) and the resolver. */
  transport?: OutboundTransport;
  lookup?: Lookup;
  /** Tests: the allow-list (default: PKI_ALLOWED_PRIVATE_CIDRS). */
  allow?: AllowList | null;
  /** The pinned authority (default: PKI_NDES_CA_FILE). */
  ca?: string | Buffer;
  timeoutMs?: number;
}

let caCache: { file: string; pem: string | null } | null = null;
function ndesCa(): string | undefined {
  const file = String(process.env.PKI_NDES_CA_FILE ?? '').trim();
  if (!file) return undefined;
  if (caCache?.file !== file) {
    let pem: string | null = null;
    try {
      pem = readFileSync(file, 'utf8');
      if (!pem.includes('-----BEGIN CERTIFICATE-----')) pem = null;
    } catch {
      pem = null;
    }
    caCache = { file, pem };
  }
  return caCache.pem ?? undefined;
}

const originOf = (u: URL): string => `${u.protocol}//${u.host}`.toLowerCase();

/** Fetches one challenge from the NDES administration page. Throws NdesError (never with the challenge or the password). */
export async function fetchNdesChallenge(o: NdesFetchOptions): Promise<string> {
  let target: URL;
  try {
    target = (await assertPkiUrl(o.adminUrl, { https: true, lookup: o.lookup, allow: o.allow })).url;
  } catch (err) {
    if (err instanceof PkiUrlError) {
      throw new NdesError(err.code === 'url_insecure' ? 'ndes_insecure' : err.code === 'url_unresolved' ? 'ndes_unreachable' : 'ndes_url_refused',
        'the NDES address is refused', err.code === 'url_unresolved');
    }
    throw err;
  }
  const origin = originOf(target);
  const base = o.transport ?? undiciTransport;
  let unresolved = false;
  const transport: OutboundTransport = {
    // The PKI screening replaces the brain's public-only rule (the allow-list of the operator).
    resolve: async (u) => {
      try {
        return (await assertPkiUrl(u.toString(), { https: true, lookup: o.lookup, allow: o.allow })).addresses;
      } catch (err) {
        // A name that does not resolve this time (the first check passed) is a transient failure, not a refusal.
        if (err instanceof PkiUrlError && err.code === 'url_unresolved') unresolved = true;
        throw err;
      }
    },
    get: (u, init) => base.get(u, init),
  };
  const authorization = `Basic ${Buffer.from(`${o.username}:${o.password}`, 'utf8').toString('base64')}`;
  const ca = o.ca ?? ndesCa();
  for (let hop = 0; ; hop++) {
    let r: Awaited<ReturnType<typeof outboundGetBytes>>;
    try {
      r = await outboundGetBytes(target.toString(), {
        allowedHosts: [target.hostname], timeoutMs: o.timeoutMs ?? NDES_TIMEOUT_MS, maxBytes: NDES_MAX_BYTES,
        headers: { authorization, accept: 'text/html', 'cache-control': 'no-cache' }, transport, ...(ca ? { ca } : {}),
      });
    } catch (err) {
      if (unresolved || !isOutboundError(err)) throw new NdesError('ndes_unreachable', 'the NDES server is unreachable', true);
      switch (err.kind) {
        case 'timeout': throw new NdesError('ndes_timeout', 'the NDES server did not answer in time', true);
        case 'tooLarge': throw new NdesError('ndes_too_large', 'the NDES page is too large');
        case 'ssrf': case 'hostRefused': throw new NdesError('ndes_url_refused', 'the NDES address is refused');
        case 'insecure': case 'invalidUrl': throw new NdesError('ndes_insecure', 'the NDES address is refused');
        default: {
          const tls = !!err.code && /CERT|SELF_SIGNED|TLS|SSL|VERIFY/.test(err.code);
          throw tls ? new NdesError('ndes_tls', 'the NDES certificate is not trusted') : new NdesError('ndes_unreachable', 'the NDES server is unreachable', true);
        }
      }
    }
    if (r.status >= 300 && r.status < 400) {
      let next: URL | null = null;
      try { next = r.location ? new URL(r.location, target) : null; } catch { next = null; }
      if (!next || originOf(next) !== origin || hop >= MAX_REDIRECTS) throw new NdesError('ndes_redirect', 'the NDES server redirected elsewhere');
      target = next;
      continue;
    }
    if (r.status === 401) throw new NdesError('ndes_unauthorized', 'the NDES server refused the account');
    if (r.status === 403) throw new NdesError('ndes_forbidden', 'the NDES account may not request challenges');
    if (r.status < 200 || r.status >= 300) throw new NdesError('ndes_http_error', `the NDES server answered ${r.status}`, r.status >= 500);
    return parseNdesAdminPage(r.body);
  }
}
