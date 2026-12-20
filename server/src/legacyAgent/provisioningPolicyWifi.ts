import type { Knex } from 'knex';
import { SITE_PROVISIONING_WIFI_LIMITS as W, type SiteProvisioningPolicyWifi } from '@obligarth/shared';
import { db } from '../db';
import { AppError } from '../middleware/errorHandler';
import { openPolicySecret } from './policyDelivery';
import type { ProvisioningWifi } from './provisioningQr';

// =============================================================================
// The Wi-Fi of a policy in the provisioning QR code of a new phone (owner request of 20/12/2026: « celui de la
// politique », the password too, no one types it). The networks WPA2-PSK of the agent sections of the tenant's
// published policies (current version, not archived): the console lists their SSID and policy name, never a secret;
// the server opens the passphrase in the tenant's vault when it draws the QR code and writes it there only (never
// stored, never logged, never sent back apart from the image). EAP networks are left out: the QR code carries no EAP.
// =============================================================================

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const plain = (s: string): boolean => !/[\u0000-\u001f\u007f]/.test(s);
const MAX_LISTED = 50;

interface Found { policyId: number; policyName: string; ssid: string; hidden: boolean; psk: unknown }

async function found(q: Knex | Knex.Transaction, tenantId: number, policyId?: number): Promise<Found[]> {
  const rows = await q('policies as p').join('policy_versions as v', 'v.id', 'p.current_version_id')
    .where('p.tenant_id', tenantId).whereNull('p.archived_at').where('v.state', 'published')
    .modify((b) => { if (policyId !== undefined) b.where('p.id', policyId); })
    .orderBy('p.name').select('p.id as id', 'p.name as name', 'v.content as content') as Array<{ id: number; name: string; content: unknown }>;
  const out: Found[] = [];
  for (const r of rows) {
    const content = typeof r.content === 'string' ? (JSON.parse(r.content) as unknown) : r.content;
    const agent = isObj(content) && isObj(content.sections) ? content.sections.legacyAgent : undefined;
    const wifi = isObj(agent) && Array.isArray(agent.wifi) ? agent.wifi : [];
    for (const w of wifi) {
      if (!isObj(w) || w.security !== 'wpa2_psk' || typeof w.ssid !== 'string' || w.psk === undefined) continue;
      const ssid = w.ssid;
      if (!ssid || Buffer.byteLength(ssid, 'utf8') > W.ssidBytes || !plain(ssid)) continue;
      if (out.some((o) => o.policyId === Number(r.id) && o.ssid === ssid)) continue;
      out.push({ policyId: Number(r.id), policyName: String(r.name ?? '').slice(0, 200), ssid, hidden: w.hidden === true, psk: w.psk });
    }
  }
  return out;
}

/** The networks the console offers (SSID, hidden, policy): never a secret. */
export async function listPolicyWifi(tenantId: number): Promise<SiteProvisioningPolicyWifi[]> {
  return (await found(db, tenantId)).slice(0, MAX_LISTED).map(({ policyId, policyName, ssid, hidden }) => ({ policyId, policyName, ssid, hidden }));
}

/** The network of a policy with its passphrase opened, for the QR code only. 409 provisioningPolicyWifiUnavailable when
 *  the policy, its network or its passphrase cannot be had (never which secret, never its value). */
export async function policyWifiForQr(tenantId: number, policyId: number, ssid: string): Promise<ProvisioningWifi> {
  const unavailable = (): AppError => new AppError(409, 'The Wi-Fi of this policy cannot be written in the QR code', 'provisioningPolicyWifiUnavailable');
  return db.transaction(async (trx) => {
    const item = (await found(trx, tenantId, policyId)).find((f) => f.ssid === ssid);
    if (!item) throw unavailable();
    const password = await openPolicySecret(trx, tenantId, item.psk);
    if (password === null || password.length < W.passwordMin || password.length > W.passwordMax || !plain(password)) throw unavailable();
    return { ssid: item.ssid, security: 'WPA', password, hidden: item.hidden };
  });
}
