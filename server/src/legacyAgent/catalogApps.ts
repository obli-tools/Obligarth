import { createHash } from 'node:crypto';
import type { Knex } from 'knex';
import { AGENT_REQUIRED_APP_KEY_PREFIX, agentRequiredAppKey } from '@obligarth/shared';
import { tenantFrozen } from '../guard/frozen';
import { legacyAgentPrivacyRulesFor } from '../privacy/profiles';
import { legacyAgentCommands, managedPackages, wakeAfterCommit } from './commands';

// =============================================================================
// The APKs of the catalog (kind apk, P0-7 T8, §4.4) and the bridge agent: their installs are the required-apps job's
// (requiredApps.ts: an assignment brings agent:requiredApp[<package>] of source 'app', the entry read from the app's
// published version), marked by an idempotency key 'catapp:<device>:<package id>:<app id>:<UTC day>'. What is new
// here is the uninstall when the assignment goes away (catalog only), run by the same pass as reconcileTenant, under its
// lock and within its budget:
//   for each device of the channel legacy_agent (enrolled, not revoked), each package an app.install of the job with a
//   'catapp:' key installed (acknowledged), that has no effective key agent:requiredApp[<package>] any more (whatever
//   its source: a policy that requires it keeps it), that is one of managedPackages(device), that no other install put
//   on the device (by hand, a policy's required app, the bench: never removed), still in the inventory (an absent app
//   needs nothing; unknown counts as present), not uninstalled since its install: an app.uninstall, origin 'system',
//   actor j:legacy-agent.required-apps, key 'catapp-rm:<device>:<package>:<app id>:<install>' (once per install),
//   held by the tenant's freeze and the restrictions matrix on legacy_agent.apps per device.
// A version withdrawn leaves the key (nothing installed, nothing removed: D7).
// =============================================================================

export const CATALOG_INSTALL_KEY_PREFIX = 'catapp:';
export const CATALOG_UNINSTALL_KEY_PREFIX = 'catapp-rm:';
const IDEMPOTENCY_MAX = 200;

/** The idempotency key of an install of the catalog (requiredApps.ts). */
export function catalogInstallKey(deviceId: number, packageId: string, appId: number, day: string): string {
  return `${CATALOG_INSTALL_KEY_PREFIX}${deviceId}:${packageId.toLowerCase()}:${appId}:${day}`;
}

/** The parts of an install key of the catalog; null for any other key. */
export function parseCatalogInstallKey(key: string | null | undefined): { deviceId: number; packageId: string; appId: number } | null {
  if (typeof key !== 'string' || !key.startsWith(CATALOG_INSTALL_KEY_PREFIX)) return null;
  const parts = key.slice(CATALOG_INSTALL_KEY_PREFIX.length).split(':');
  if (parts.length !== 4) return null;
  const deviceId = Number(parts[0]);
  const appId = Number(parts[2]);
  if (!Number.isSafeInteger(deviceId) || deviceId <= 0 || !Number.isSafeInteger(appId) || appId <= 0 || !/^[0-9a-f-]{36}$/.test(parts[1])) return null;
  return { deviceId, packageId: parts[1], appId };
}

/** The idempotency key of the uninstall following one install of the catalog (within the 200 characters of the queue:
 *  a long package name is replaced by its digest). */
export function catalogUninstallKey(deviceId: number, packageName: string, appId: number, installCommandId: string): string {
  const tail = `:${appId}:${installCommandId.toLowerCase().replace(/-/g, '').slice(0, 12)}`;
  const k = `${CATALOG_UNINSTALL_KEY_PREFIX}${deviceId}:${packageName}${tail}`;
  return k.length <= IDEMPOTENCY_MAX ? k
    : `${CATALOG_UNINSTALL_KEY_PREFIX}${deviceId}:${createHash('sha256').update(packageName).digest('hex').slice(0, 40)}${tail}`;
}

// ── The decision (pure) ──────────────────────────────────────────────────────

export interface CatalogUninstallFacts {
  /** A key agent:requiredApp[<package>] effective on the device (not removed), whatever its source. */
  stillRequired: boolean;
  /** The package is one of managedPackages(device) (a successful app.install put it there). */
  managed: boolean;
  /** An app.install of this package acknowledged on the device that is not an install of the catalog (by hand, a
   *  policy's required app): the package is not the catalog's alone. */
  otherSource: boolean;
  /** An app.uninstall of this package created after the last install of the catalog (any origin, any state). */
  uninstalledSince: boolean;
  /** The inventory: true present, false absent, null unknown (none yet, or limited to the managed apps). */
  present: boolean | null;
  frozen: boolean;
  restricted: boolean;
}

export type CatalogUninstallDecision = 'due' | 'still_required' | 'not_managed' | 'other_source' | 'done' | 'absent' | 'frozen' | 'restricted';

/** Is the uninstall of a package the catalog installed due on one device (pure)? Never a package another path put
 *  there, never one still required, never twice. */
export function catalogUninstallDecision(f: CatalogUninstallFacts): CatalogUninstallDecision {
  if (f.stillRequired) return 'still_required';
  if (!f.managed) return 'not_managed';
  if (f.otherSource) return 'other_source';
  if (f.uninstalledSince) return 'done';
  if (f.present === false) return 'absent';
  if (f.frozen) return 'frozen';
  if (f.restricted) return 'restricted';
  return 'due';
}

// ── The pass ─────────────────────────────────────────────────────────────────

export interface CatalogUninstallDeps {
  /** The job's actor (j:legacy-agent.required-apps). */
  actor: string;
  /** What the shared budget of the job still allows (read under the tenant's lock). */
  budget: (trx: Knex.Transaction) => Promise<number>;
  /** The devices the restrictions matrix holds for legacy_agent.apps. */
  restricted: (ids: number[]) => Promise<Set<number>>;
  log: { info: (o: object, m: string) => void; warn: (o: object, m: string) => void };
}

export interface CatalogUninstallOutput { candidates: number; queued: number; deferred: number; held: number; failed: number }

interface Candidate { deviceId: number; packageName: string; appId: number; installId: string; installedAt: number }

/**
 * The uninstalls of a pass over a tenant (every device, or those given), in `trx` (the tenant's context, the advisory
 * lock of the job taken by the caller). Never throws for one uninstall (savepoint, counted failed).
 */
export async function reconcileCatalogUninstalls(trx: Knex.Transaction, tenantId: number, deviceIds: number[] | undefined,
  deps: CatalogUninstallDeps): Promise<CatalogUninstallOutput> {
  const out: CatalogUninstallOutput = { candidates: 0, queued: 0, deferred: 0, held: 0, failed: 0 };
  let qb = trx('legacy_agent_commands as c')
    .join('legacy_agent_devices as a', function j() { this.on('a.tenant_id', '=', 'c.tenant_id').andOn('a.device_id', '=', 'c.device_id'); })
    .join('devices as d', function j() { this.on('d.tenant_id', '=', 'c.tenant_id').andOn('d.id', '=', 'c.device_id'); })
    .where({ 'c.tenant_id': tenantId, 'c.request_type': 'app.install', 'c.actor': deps.actor, 'c.state': 'acknowledged' })
    .where('c.idempotency_key', 'like', `${CATALOG_INSTALL_KEY_PREFIX}%`)
    .whereNull('a.revoked_at').where({ 'd.enrollment_state': 'enrolled', 'd.management_channel': 'legacy_agent' });
  if (deviceIds) qb = qb.whereIn('c.device_id', deviceIds);
  const installs = await qb.orderBy('c.completed_at', 'desc')
    .select('c.id', 'c.device_id', 'c.idempotency_key', 'c.completed_at', trx.raw("c.params->>'packageName' AS package_name")) as
    Array<{ id: string; device_id: number; idempotency_key: string; completed_at: Date | null; package_name: string | null }>;
  // The last install of the catalog of each device and package.
  const last = new Map<string, Candidate>();
  for (const r of installs) {
    const k = parseCatalogInstallKey(r.idempotency_key);
    if (!k || !r.package_name) continue;
    const key = `${Number(r.device_id)}|${r.package_name}`;
    if (!last.has(key)) {
      last.set(key, { deviceId: Number(r.device_id), packageName: r.package_name, appId: k.appId, installId: String(r.id), installedAt: r.completed_at ? new Date(r.completed_at).getTime() : 0 });
    }
  }
  if (last.size === 0) return out;
  const cands = [...last.values()];
  const devIds = [...new Set(cands.map((c) => c.deviceId))];
  const names = [...new Set(cands.map((c) => c.packageName))];

  const required = new Set((await trx('device_effective_settings').where({ tenant_id: tenantId, removed: false }).whereIn('device_id', devIds)
    .whereIn('setting_key', names.map(agentRequiredAppKey)).select('device_id', 'setting_key') as Array<{ device_id: number; setting_key: string }>)
    .map((r) => `${Number(r.device_id)}|${r.setting_key.slice(AGENT_REQUIRED_APP_KEY_PREFIX.length, -1)}`));
  const others = await trx('legacy_agent_commands').where({ tenant_id: tenantId, request_type: 'app.install', state: 'acknowledged' })
    .whereIn('device_id', devIds).whereRaw("params->>'packageName' = ANY (?::text[])", [names])
    .where((w) => w.whereNot('actor', deps.actor).orWhereNull('idempotency_key').orWhere('idempotency_key', 'not like', `${CATALOG_INSTALL_KEY_PREFIX}%`))
    .select('device_id', trx.raw("params->>'packageName' AS package_name")) as Array<{ device_id: number; package_name: string }>;
  const otherSet = new Set(others.map((o) => `${Number(o.device_id)}|${o.package_name}`));
  const uninstalls = await trx('legacy_agent_commands').where({ tenant_id: tenantId, request_type: 'app.uninstall' })
    .whereIn('device_id', devIds).whereRaw("params->>'packageName' = ANY (?::text[])", [names])
    .select('device_id', 'created_at', trx.raw("params->>'packageName' AS package_name")) as Array<{ device_id: number; created_at: Date; package_name: string }>;
  const lastUninstall = new Map<string, number>();
  for (const u of uninstalls) {
    const k = `${Number(u.device_id)}|${u.package_name}`;
    lastUninstall.set(k, Math.max(lastUninstall.get(k) ?? 0, new Date(u.created_at).getTime()));
  }
  const inv = await trx('legacy_agent_devices').where({ tenant_id: tenantId }).whereIn('device_id', devIds).select('device_id', 'last_inventory_at') as
    Array<{ device_id: number; last_inventory_at: Date | null }>;
  const inventoried = new Set(inv.filter((r) => r.last_inventory_at).map((r) => Number(r.device_id)));
  const presentSet = new Set((await trx('device_apps').where({ tenant_id: tenantId, source: 'agent_report' }).whereIn('device_id', devIds)
    .whereIn('identifier', names).select('device_id', 'identifier') as Array<{ device_id: number; identifier: string }>)
    .map((a) => `${Number(a.device_id)}|${a.identifier}`));
  const appsLimited = (await legacyAgentPrivacyRulesFor(trx, tenantId)).installedApps === 'managed_only';
  const frozen = await tenantFrozen(trx, tenantId, 'legacy_agent');
  const restricted = await deps.restricted(devIds);
  const managedOf = new Map<number, Set<string>>();

  const due: Candidate[] = [];
  for (const c of cands) {
    const k = `${c.deviceId}|${c.packageName}`;
    const facts = (managed: boolean): CatalogUninstallFacts => ({
      stillRequired: required.has(k), managed, otherSource: otherSet.has(k), uninstalledSince: (lastUninstall.get(k) ?? 0) >= c.installedAt && lastUninstall.has(k),
      present: presentSet.has(k) ? true : (inventoried.has(c.deviceId) && !appsLimited ? false : null),
      frozen, restricted: restricted.has(c.deviceId),
    });
    // managedPackages read only for a pair every other fact makes due.
    if (catalogUninstallDecision(facts(true)) !== 'due') continue;
    out.candidates++;
    if (!managedOf.has(c.deviceId)) managedOf.set(c.deviceId, await managedPackages(trx, tenantId, c.deviceId));
    if (catalogUninstallDecision(facts(managedOf.get(c.deviceId)!.has(c.packageName))) === 'due') due.push(c);
  }
  if (due.length === 0) return out;
  const budget = await deps.budget(trx);
  const chosen = due.sort((a, b) => a.deviceId - b.deviceId || (a.packageName < b.packageName ? -1 : 1)).slice(0, budget);
  out.deferred = due.length - chosen.length;
  const woken: number[] = [];
  for (const c of chosen) {
    try {
      const o = await trx.transaction((sp) => legacyAgentCommands.enqueue(sp, {
        tenantId, requestType: 'app.uninstall', deviceIds: [c.deviceId], params: { packageName: c.packageName }, origin: 'system', actor: deps.actor,
        reason: `App ${c.packageName} of the catalog (app #${c.appId}) no longer assigned`.slice(0, 500),
        idempotencyKey: catalogUninstallKey(c.deviceId, c.packageName, c.appId, c.installId),
      }));
      if (!o.replayed) {
        out.queued += o.targets;
        if (o.held) out.held += o.targets;
        else if (o.targets > 0) woken.push(c.deviceId);
      }
    } catch (err) {
      out.failed++;
      deps.log.warn({ tenantId, deviceId: c.deviceId, message: (err as Error)?.message?.slice(0, 200) }, 'legacy agent: catalog app uninstall not queued');
    }
  }
  if (woken.length > 0) wakeAfterCommit(trx, tenantId, [...new Set(woken)]);
  if (out.deferred > 0) deps.log.info({ tenantId, deferred: out.deferred, budget }, 'legacy agent: catalog app uninstalls deferred by the per-run limit');
  return out;
}
