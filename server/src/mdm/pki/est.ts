import { isOutboundError, outboundGetBytes, undiciTransport, type OutboundTransport } from '../../utils/outboundHttp';
import { assertPkiUrl, PkiUrlError, type AllowList, type Lookup } from './network';

// =============================================================================
// EST connectors (P0-3 T10, §4.9, P03-D4): the brain side of the test. apple-edge is the registration authority: it
// relays simpleenroll to the EST server with the RA identity (TLS client), so the brain never holds that identity.
// A test proves the address and the network only: GET <est_url>/cacerts (RFC 7030 §4.1, public, no client
// certificate), 10 seconds at most, 256 KiB at most, the addresses screened by the PKI rule (network.ts: private ranges
// refused unless PKI_ALLOWED_PRIVATE_CIDRS lists them), no redirect. The TLS certificate of the server is checked
// against the default store, then against the anchors of the client PKI (an EST server whose web certificate comes
// from the enterprise CA).
// =============================================================================

export const EST_TIMEOUT_MS = 10_000;
const EST_MAX_BYTES = 256 * 1024;

export class EstError extends Error {
  constructor(public readonly code: string, message: string, public readonly retryable = false) {
    super(message);
    this.name = 'EstError';
  }
}

export function isEstError(err: unknown): err is EstError {
  return err instanceof EstError;
}

/** The EST base URL kept on the connector: https, no credentials, query nor fragment, no trailing slash. null if not. */
export function normalizeEstUrl(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || !u.hostname || u.username || u.password || u.search || u.hash) return null;
  return u.toString().replace(/\/+$/, '');
}

export interface EstProbeOptions {
  estUrl: string;
  anchorPem?: string | null;
  timeoutMs?: number;
  lookup?: Lookup;
  allow?: AllowList | null;
  transport?: OutboundTransport;
}

/** Probes an EST server (GET …/cacerts). Throws EstError with a code for the console; never a secret. */
export async function probeEstServer(o: EstProbeOptions): Promise<void> {
  let target: URL;
  try {
    target = (await assertPkiUrl(`${o.estUrl}/cacerts`, { https: true, lookup: o.lookup, allow: o.allow })).url;
  } catch (err) {
    if (err instanceof PkiUrlError) {
      throw new EstError(err.code === 'url_unresolved' ? 'est_unreachable' : 'est_url_refused', 'the EST address is refused', err.code === 'url_unresolved');
    }
    throw err;
  }
  const base = o.transport ?? undiciTransport;
  const transport: OutboundTransport = {
    // The PKI screening replaces the brain's public-only rule (the allow-list of the operator).
    resolve: async (u) => (await assertPkiUrl(u.toString(), { https: true, lookup: o.lookup, allow: o.allow })).addresses,
    get: (u, init) => base.get(u, init),
  };
  const get = (ca?: string) => outboundGetBytes(target.toString(), {
    allowedHosts: [target.hostname], timeoutMs: o.timeoutMs ?? EST_TIMEOUT_MS, maxBytes: EST_MAX_BYTES,
    headers: { accept: 'application/pkcs7-mime' }, transport, ...(ca ? { ca } : {}),
  });
  const isTls = (err: unknown) => isOutboundError(err) && !!err.code && /CERT|SELF_SIGNED|TLS|SSL|VERIFY/.test(err.code);
  let r: Awaited<ReturnType<typeof outboundGetBytes>>;
  try {
    try {
      r = await get();
    } catch (err) {
      if (!o.anchorPem || !isTls(err)) throw err;
      r = await get(o.anchorPem);
    }
  } catch (err) {
    if (!isOutboundError(err)) throw new EstError('est_unreachable', 'the EST server is unreachable', true);
    switch (err.kind) {
      case 'timeout': throw new EstError('est_timeout', 'the EST server did not answer in time', true);
      case 'tooLarge': throw new EstError('est_http_error', 'the EST answer is too large');
      case 'ssrf': case 'hostRefused': case 'insecure': case 'invalidUrl': throw new EstError('est_url_refused', 'the EST address is refused');
      default:
        throw isTls(err) ? new EstError('est_tls', 'the EST certificate is not trusted') : new EstError('est_unreachable', 'the EST server is unreachable', true);
    }
  }
  if (r.status < 200 || r.status >= 300) throw new EstError('est_http_error', `the EST server answered ${r.status}`, r.status >= 500);
}
