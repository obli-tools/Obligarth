import { lookup as dnsLookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { assertPublicHttpUrl, notifyRefusal } from '../../utils/ssrfGuard';

// =============================================================================
// Where the brain may reach an outside CA (P0-3 §4.3, decision P03-D6): the URL of an outside SCEP server and of an
// NDES administration page. Refused by default as any outbound target of the brain (utils/ssrfGuard.ts: loopback,
// private, link-local, reserved ranges), except the ranges the operator lists in PKI_ALLOWED_PRIVATE_CIDRS (an AD CS
// on the LAN): comma or space separated CIDRs ('10.20.0.0/16, fd00:1::/64'), read from process.env at each check
// (empty or unset: every private address refused). An invalid entry is ignored (never widens the list).
// The name is resolved once, every address screened; the caller pins its connection to those addresses.
// =============================================================================

export type Address = { address: string; family: number };
export type Lookup = (host: string) => Promise<Address[]>;

export class PkiUrlError extends Error {
  readonly code: 'url_invalid' | 'url_insecure' | 'url_refused' | 'url_unresolved';
  constructor(code: PkiUrlError['code'], message: string) {
    super(message);
    this.code = code;
    this.name = 'PkiUrlError';
  }
}

export interface AllowList {
  list: BlockList;
  /** The entries kept (for the logs of the operator; never a secret). */
  entries: string[];
  /** The entries refused as invalid. */
  invalid: string[];
}

/** The allow-list of PKI_ALLOWED_PRIVATE_CIDRS, or null when it lists nothing valid. */
export function allowedPrivateCidrs(raw: string | undefined = process.env.PKI_ALLOWED_PRIVATE_CIDRS): AllowList | null {
  const list = new BlockList();
  const entries: string[] = [];
  const invalid: string[] = [];
  for (const item of String(raw ?? '').split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)) {
    const m = /^([0-9A-Fa-f:.]+)\/([0-9]{1,3})$/.exec(item);
    const v = m ? isIP(m[1]) : 0;
    const prefix = m ? Number(m[2]) : -1;
    if (!m || v === 0 || prefix > (v === 4 ? 32 : 128)) { invalid.push(item.slice(0, 64)); continue; }
    try {
      list.addSubnet(m[1], prefix, v === 4 ? 'ipv4' : 'ipv6');
      entries.push(`${m[1]}/${prefix}`);
    } catch {
      invalid.push(item.slice(0, 64));
    }
  }
  return entries.length ? { list, entries, invalid } : null;
}

/** Why the brain may not connect to `ip` for a PKI call, or null. An address of the allow-list is always admitted. */
export function pkiAddressRefusal(ip: string, family: number, allow: AllowList | null): string | null {
  const address = String(ip ?? '').replace(/%.*$/, '');
  if (allow && allow.list.check(address, family === 6 ? 'ipv6' : 'ipv4')) return null;
  return notifyRefusal(address, family, 'public');
}

const defaultLookup: Lookup = async (host) => dnsLookup(host, { all: true });

/**
 * Checks a URL of an outside CA and returns the addresses to connect to. `https`: only https (NDES, P03-D5). Without
 * allow-list, the URL goes through assertPublicHttpUrl first (the brain's rule for its outbound targets); then every
 * address is screened (pkiAddressRefusal). Throws PkiUrlError.
 */
export async function assertPkiUrl(raw: string, o: { https?: boolean; lookup?: Lookup; allow?: AllowList | null } = {}):
  Promise<{ url: URL; addresses: Address[] }> {
  let url: URL;
  try {
    url = new URL(String(raw ?? ''));
  } catch {
    throw new PkiUrlError('url_invalid', 'invalid URL');
  }
  if (url.protocol !== 'https:' && (o.https || url.protocol !== 'http:')) throw new PkiUrlError('url_insecure', `refused scheme ${url.protocol}`);
  if (url.username || url.password) throw new PkiUrlError('url_invalid', 'credentials in the URL');
  const name = url.hostname.replace(/^\[(.*)\]$/, '$1');
  if (!name) throw new PkiUrlError('url_invalid', 'invalid URL');
  const allow = o.allow === undefined ? allowedPrivateCidrs() : o.allow;
  if (!allow && !o.lookup) {
    try {
      await assertPublicHttpUrl(url.toString());
    } catch (err) {
      const m = (err as Error)?.message ?? '';
      throw new PkiUrlError(m.startsWith('Could not resolve') ? 'url_unresolved' : 'url_refused', 'refused destination');
    }
  }
  const v = isIP(name);
  let all: Address[];
  if (v) all = [{ address: name, family: v }];
  else if (/^(localhost|localhost\.localdomain)$/i.test(name)) all = [{ address: '127.0.0.1', family: 4 }];
  else {
    try {
      all = await (o.lookup ?? defaultLookup)(name);
    } catch {
      throw new PkiUrlError('url_unresolved', 'the name of the URL does not resolve');
    }
  }
  if (!all.length) throw new PkiUrlError('url_unresolved', 'the name of the URL does not resolve');
  for (const a of all) {
    if (pkiAddressRefusal(a.address, a.family, allow)) throw new PkiUrlError('url_refused', 'refused destination');
  }
  return { url, addresses: all };
}
