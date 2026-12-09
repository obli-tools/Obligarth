import { createHash } from 'node:crypto';
import type { Knex } from 'knex';
import {
  AGENT_KIOSK_KEY, AGENT_REMOVED_APP_KEY_PREFIX, AGENT_REQUIRED_APP_KEY_PREFIX, agentKnoxKey, agentRequiredAppKey, isAgentPackageName,
  isReservedRemovedAppPackage, kioskTilePackages, parseAgentKey,
  type LegacyAgentCommandState, type LegacyAgentRemovedAppReason, type LegacyAgentRemovedAppState, type LegacyAgentRemovedAppView,
} from '@obligarth/shared';
import { tenantFrozen } from '../guard/frozen';
import { currentProfile, legacyAgentPrivacyRulesFor } from '../privacy/profiles';
import { legacyAgentCommands, wakeAfterCommit } from './commands';

// =============================================================================
// Apps to remove of the bridge agent policies: the list removedApps of the section legacyAgent (package names),
// resolved like any agent:* setting (agent:removedApp[<package>], value true: inheritance, priorities, exclusions,
// impact preview and publication thresholds) but never compiled for the agent (policyChannel.ts): the server removes
// them by the app.uninstall every agent already knows, with the parameters of the console path. Nothing in the agent
// nor in what it receives changes. Run by the pass of the required apps (requiredApps.ts reconcileTenant), after its
// installs and the uninstalls of the catalog, under its lock, with its actor, within a budget OF ITS OWN (below): an
// uninstall the user never answers (no Knox: a prompt, the command stays sent) never holds an install back.
//   what       the effective settings agent:removedApp[…] of the enrolled, not revoked bridge devices, from a policy of
//              the tenant (the list binds its section to its tenant, validate.ts: never one shared by the master),
//              available, the package still in the list of the policy version that is the source; the last
//              inventory (device_apps, agent_report);
//   decision   removedAppDecision (pure), in this order: the device must also have the package (a key
//              agent:requiredApp[<package>] effective, whatever its source and its availability: REQUIRED WINS, skipped);
//              a package the server never removes (isReservedRemovedAppPackage, the tiles of the device's effective
//              enabled kiosk: skipped, a second lock behind the validation, which sees one section only); a package the
//              device's effective Knox list uninstallBlocked holds (skipped: the uninstall would fail, the validation
//              refuses it within one section); no inventory yet (skipped); the app not in the last inventory (absent:
//              nothing to do; but skipped, inventory_limited, when the tenant's privacy profile limits the inventory
//              to the managed apps: the absence proves nothing, as for the required apps); a system app (is_system: the
//              agent cannot uninstall it, it belongs to knox.disabledApps and to the bench; skipped); an app.uninstall
//              open (pending, sent) for the device and the package, whatever its origin (queued); one acknowledged after
//              the last inventory (awaiting_inventory); an app.install of the package open (skipped: never against an
//              install on its way); 3 failed uninstalls of this job for the package over the last 7 days (failed: an end
//              error, rejected or expired, or an uninstall acknowledged that the next inventory still shows, which is
//              also what an app someone puts back looks like: never a loop); the last uninstall of this job for the
//              package queued less than 24 hours ago, whatever its end (backoff); a frozen tenant, an inactive device
//              administrator, no contact for 24 hours, an inventory older than 6 hours or than the current privacy
//              profile (skipped; the caller asks the device for an inventory); the restrictions matrix on
//              legacy_agent.apps for the device (skipped); otherwise due;
//   pace       REMOVED_APPS_PER_RUN uninstalls per tenant over the sliding window of the installs, and at most
//              REMOVED_APPS_MAX_OPEN of them open (pending, sent) at once (those queued in the last
//              REMOVED_APPS_OPEN_HOURS), counted in the queue by their idempotency key under the job's lock; the
//              installs and the catalog's uninstalls count theirs without these (requiredApps.ts): two budgets;
//   queue      legacyAgentCommands.enqueue, origin 'system', the job's actor, one device per call, in a savepoint, the
//              devices by increasing id; an idempotency key 'removed-app:<device>:<package>:<UTC day>'.
// Never an install here, and the installs of the job never concern a package this pass removes (required wins on both
// sides): no install/uninstall loop. Emergency stop: remove the package from removedApps, or freeze the tenant.
// =============================================================================

export const REMOVED_APP_KEY_PREFIX = 'removed-app:';
export const REMOVED_APPS_MAX_FAILURES = 3;
export const REMOVED_APPS_FAILURE_WINDOW_DAYS = 7;
export const REMOVED_APPS_RETRY_HOURS = 24;
export const REMOVED_APPS_SILENCE_HOURS = 24;
export const REMOVED_APPS_INVENTORY_MAX_AGE_HOURS = 6;
/** The uninstalls this pass queues at most per tenant over the window, and those open at once (queued in the last
 *  REMOVED_APPS_OPEN_HOURS): a budget of its own, the installs of the job never wait for an uninstall. */
export const REMOVED_APPS_PER_RUN = 50;
export const REMOVED_APPS_WINDOW_MINUTES = 9;
export const REMOVED_APPS_MAX_OPEN = REMOVED_APPS_PER_RUN;
export const REMOVED_APPS_OPEN_HOURS = 6;

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const IDEMPOTENCY_MAX = 200;
const OPEN_STATES: readonly LegacyAgentCommandState[] = ['pending', 'sent'];
const FAILED_STATES: readonly LegacyAgentCommandState[] = ['error', 'rejected', 'expired'];

const ms = (v: unknown): number | null => (v ? new Date(v as string | Date).getTime() : null);
const iso = (v: number | null): string | null => (v === null ? null : new Date(v).toISOString());

/** The idempotency key of the uninstall of a package on a device for one UTC day (within the 200 characters of the
 *  queue: a long package name is replaced by its digest). */
export function removedAppKey(deviceId: number, packageName: string, day: string): string {
  const k = `${REMOVED_APP_KEY_PREFIX}${deviceId}:${packageName}:${day}`;
  return k.length <= IDEMPOTENCY_MAX ? k
    : `${REMOVED_APP_KEY_PREFIX}${deviceId}:${createHash('sha256').update(packageName).digest('hex').slice(0, 40)}:${day}`;
}

/** The budget of a pass (pure): the per-window limit less the uninstalls of the window, the open cap less those open. */
export function removalBudget(queuedInWindow: number, open: number): number {
  return Math.max(0, Math.min(REMOVED_APPS_PER_RUN - queuedInWindow, REMOVED_APPS_MAX_OPEN - open));
}

/** The predicate of the commands of this pass in the queue (their idempotency key): the budget of the installs leaves
 *  them out with its negation (requiredApps.ts). */
export const REMOVED_APP_KEY_LIKE = `${REMOVED_APP_KEY_PREFIX}%`;

/** The uninstalls of this pass in the queue of a tenant (what its budget counts). */
export function removedAppCommands(q: Knex | Knex.Transaction, tenantId: number, actor: string): Knex.QueryBuilder {
  return q('legacy_agent_commands').where({ tenant_id: tenantId, origin: 'system', actor, request_type: 'app.uninstall' })
    .where('idempotency_key', 'like', REMOVED_APP_KEY_LIKE);
}

/** What the budget of the apps to remove still allows, read in `trx` (under the job's lock). */
export async function removedAppsBudget(trx: Knex.Transaction, tenantId: number, actor: string): Promise<number> {
  const base = () => removedAppCommands(trx, tenantId, actor);
  const recent = await base().where('created_at', '>', new Date(Date.now() - REMOVED_APPS_WINDOW_MINUTES * 60_000)).count<{ n: string }[]>('* as n').first();
  const open = await base().whereIn('state', OPEN_STATES as string[]).where('created_at', '>', new Date(Date.now() - REMOVED_APPS_OPEN_HOURS * HOUR_MS))
    .count<{ n: string }[]>('* as n').first();
  return removalBudget(Number(recent?.n ?? 0), Number(open?.n ?? 0));
}

// ── The decision (pure) ──────────────────────────────────────────────────────

export interface RemovedAppCommandFact {
  id: string;
  actor: string;
  state: LegacyAgentCommandState;
  resultCode?: string | null;
  createdAt: number;
  completedAt: number | null;
}

export interface RemovedAppFacts {
  now: number;
  /** The actor of the job (its uninstalls are the attempts counted). */
  actor: string;
  /** A key agent:requiredApp[<package>] effective on the device (not removed), whatever its source. */
  required: boolean;
  /** A package the server never removes (reserved, or a tile of the device's enabled kiosk). */
  protectedPackage: boolean;
  /** The device's effective Knox list uninstallBlocked names the package (another policy: the validation refuses it
   *  within one section). */
  uninstallBlocked?: boolean;
  /** The app in the last inventory. */
  installed: { system: boolean } | null;
  /** An app.install of the package open on the device (any origin). */
  installOpen: boolean;
  device: {
    adminActive: boolean | null; lastPollAt: number | null; lastInventoryAt: number | null; frozen: boolean;
    /** The publication of the tenant's current privacy profile (an inventory before it was filtered by another rule). */
    privacySince?: number | null;
    /** The tenant's privacy profile limits the inventory to the managed apps: an app absent from it proves nothing. */
    appsLimited?: boolean;
  };
  /** The app.uninstall of this device for this package (any actor). */
  commands: RemovedAppCommandFact[];
}

export interface RemovedAppDecision {
  state: LegacyAgentRemovedAppState;
  reason: LegacyAgentRemovedAppReason | null;
  /** The failed uninstalls of this job for the package. */
  attempts: number;
  openCommandId: string | null;
  nextAttemptAt: number | null;
  lastAttempt: { commandId: string; state: LegacyAgentCommandState; resultCode: string | null; at: number } | null;
}

/** The state of one app to remove on one device (the restriction is the caller's, on due and on skipped/stale_inventory). */
export function removedAppDecision(f: RemovedAppFacts): RemovedAppDecision {
  const byNewest = [...f.commands].sort((a, b) => b.createdAt - a.createdAt || (a.id < b.id ? 1 : -1));
  const last = byNewest[0];
  const lastAttempt = last ? { commandId: last.id, state: last.state, resultCode: last.resultCode ?? null, at: last.createdAt } : null;
  const mine = byNewest.filter((c) => c.actor === f.actor);
  const windowStart = f.now - REMOVED_APPS_FAILURE_WINDOW_DAYS * DAY_MS;
  let attempts = mine.filter((c) => c.createdAt > windowStart && FAILED_STATES.includes(c.state)).length;
  const out = (state: LegacyAgentRemovedAppState, reason: LegacyAgentRemovedAppReason | null = null,
    extra: Partial<RemovedAppDecision> = {}): RemovedAppDecision =>
    ({ state, reason, attempts, openCommandId: null, nextAttemptAt: null, lastAttempt, ...extra });

  // 1. Required too (another policy, the catalog): required wins, nothing is uninstalled.
  if (f.required) return out('skipped', 'required');
  // 2. A package the server never removes.
  if (f.protectedPackage) return out('skipped', 'protected');
  // A package Knox keeps from being uninstalled on this device: the command would only fail.
  if (f.uninstallBlocked) return out('skipped', 'uninstall_blocked');
  // 3. Nothing is known of the device's apps yet.
  const lastInventoryAt = f.device.lastInventoryAt;
  if (lastInventoryAt === null) return out('skipped', 'no_inventory');
  // 4. Not there: nothing to do (idempotent). An inventory limited to the managed apps does not tell: said, never 'absent'.
  if (!f.installed) return f.device.appsLimited ? out('skipped', 'inventory_limited') : out('absent');
  // 5. A system app: the agent cannot uninstall it.
  if (f.installed.system) return out('skipped', 'system_app');
  // 6. An uninstall already open, whatever its origin.
  const open = byNewest.find((c) => OPEN_STATES.includes(c.state));
  if (open) return out('queued', null, { openCommandId: open.id });
  // 7. An uninstall acknowledged after the last inventory: the next one tells.
  if (byNewest.some((c) => c.state === 'acknowledged' && c.completedAt !== null && c.completedAt > lastInventoryAt)) return out('awaiting_inventory');
  // 8. An install of the package on its way (the console, another tool of the server): never against it.
  if (f.installOpen) return out('skipped', 'install_open');
  // 9. The failures of this job over the window: the failed ends, and the uninstalls acknowledged that a later inventory
  // still shows (refused by the device, or the app put back since): no fourth until the oldest of them leaves the window.
  const failures = mine.filter((c) => c.createdAt > windowStart
    && (FAILED_STATES.includes(c.state) || (c.state === 'acknowledged' && c.completedAt !== null && c.completedAt <= lastInventoryAt)));
  attempts = failures.length;
  if (attempts >= REMOVED_APPS_MAX_FAILURES) {
    return out('failed', null, { nextAttemptAt: failures[REMOVED_APPS_MAX_FAILURES - 1].createdAt + REMOVED_APPS_FAILURE_WINDOW_DAYS * DAY_MS });
  }
  // 10. The last attempt of this job, less than 24 hours ago (whatever its end, a cancellation included).
  if (mine[0] && mine[0].createdAt > f.now - REMOVED_APPS_RETRY_HOURS * HOUR_MS) {
    return out('backoff', null, { nextAttemptAt: mine[0].createdAt + REMOVED_APPS_RETRY_HOURS * HOUR_MS });
  }
  // 11. The device and the tenant.
  if (f.device.frozen) return out('skipped', 'frozen');
  if (f.device.adminActive !== true) return out('skipped', 'admin_inactive');
  if (f.device.lastPollAt === null || f.device.lastPollAt < f.now - REMOVED_APPS_SILENCE_HOURS * HOUR_MS) return out('skipped', 'no_contact');
  // An inventory too old, or older than the current privacy profile: the app may be gone since.
  if (lastInventoryAt < f.now - REMOVED_APPS_INVENTORY_MAX_AGE_HOURS * HOUR_MS
    || (f.device.privacySince != null && lastInventoryAt < f.device.privacySince)) {
    return out('skipped', 'stale_inventory');
  }
  return out('due');
}

/**
 * Does the bench remove this package (pure)? The station removes by ADB, at the device, with a technician: what holds
 * back the remote uninstalls (the inventory, an inactive administrator, no contact, the backoff, the failures, a system
 * app: the station falls back on `pm uninstall --user 0`, a limited inventory) does not apply; what SETS THE REMOVAL ASIDE
 * does: required too (required wins), a package the server never removes, one the device's Knox list uninstallBlocked
 * holds, a frozen tenant, the restrictions matrix on legacy_agent.apps.
 */
export function benchRemovedAppDecision(f: Pick<RemovedAppFacts, 'required' | 'protectedPackage' | 'uninstallBlocked'> & { frozen: boolean },
  restricted: boolean): 'due' | 'required' | 'protected' | 'uninstall_blocked' | 'frozen' | 'restricted' {
  if (f.required) return 'required';
  if (f.protectedPackage) return 'protected';
  if (f.uninstallBlocked) return 'uninstall_blocked';
  if (f.frozen) return 'frozen';
  if (restricted) return 'restricted';
  return 'due';
}

// ── The facts ────────────────────────────────────────────────────────────────

export interface RemovedPair {
  deviceId: number;
  packageName: string;
  availability: string;
  unavailableReason: string | null;
  /** The package is still in the list removedApps of the policy version that is the source. */
  listed: boolean;
  policy: { id: number; name: string; version: number } | null;
  installedApp: { versionCode: string | null; versionName: string | null; label: string | null; system: boolean } | null;
  facts: RemovedAppFacts;
}

export interface RemovedFacts { now: number; frozen: boolean; appsLimited?: boolean; pairs: RemovedPair[] }

/** Everything the decisions need, read in `q` (the tenant's context), a handful of grouped queries. */
export async function loadRemovedFacts(q: Knex.Transaction, tenantId: number, deviceIds: number[] | undefined, actor: string): Promise<RemovedFacts> {
  const now = Date.now();
  const sel = await q.raw(`
    SELECT e.device_id, e.setting_key, e.source_version_id, e.availability, e.unavailable_reason,
           a.admin_active, a.last_poll_at, a.last_inventory_at
      FROM obligarth.device_effective_settings e
      JOIN obligarth.legacy_agent_devices a ON a.tenant_id = e.tenant_id AND a.device_id = e.device_id
      JOIN obligarth.devices d ON d.tenant_id = e.tenant_id AND d.id = e.device_id
     WHERE e.tenant_id = ? AND e.setting_key LIKE ? AND NOT e.removed AND e.source_type = 'policy' AND e.source_tenant_id = e.tenant_id
       AND a.revoked_at IS NULL AND d.enrollment_state = 'enrolled' AND d.management_channel = 'legacy_agent'
       ${deviceIds ? 'AND e.device_id = ANY (?::int[])' : ''}
     ORDER BY e.device_id, e.setting_key`,
  [tenantId, `${AGENT_REMOVED_APP_KEY_PREFIX}%`, ...(deviceIds ? [deviceIds] : [])]) as { rows: Array<Record<string, any>> };
  const base = sel.rows.map((r) => ({ r, packageName: parseAgentKey(String(r.setting_key))?.instance ?? '' }))
    .filter((x) => isAgentPackageName(x.packageName));
  if (base.length === 0) return { now, frozen: false, appsLimited: false, pairs: [] };

  const devIds = [...new Set(base.map((x) => Number(x.r.device_id)))];
  const names = [...new Set(base.map((x) => x.packageName))];
  // The effective kiosk of each device (its tiles are never removed while it is enabled) and its effective Knox list
  // uninstallBlocked (read in their source versions; one of another tenant, the master's library, cannot be read here
  // and holds nothing: the three failures stay the last guard).
  const KNOX_BLOCKED_KEY = agentKnoxKey('uninstallBlocked');
  const guardRows = await q('device_effective_settings').where({ tenant_id: tenantId, removed: false, source_type: 'policy' })
    .whereIn('setting_key', [AGENT_KIOSK_KEY, KNOX_BLOCKED_KEY]).whereIn('device_id', devIds)
    .select('device_id', 'setting_key', 'source_version_id') as Array<{ device_id: number; setting_key: string; source_version_id: number | string | null }>;
  const kioskRows = guardRows.filter((g) => g.setting_key === AGENT_KIOSK_KEY);
  const versionIds = [...new Set([...base.map((x) => Number(x.r.source_version_id)), ...guardRows.map((k) => Number(k.source_version_id))]
    .filter((n) => Number.isSafeInteger(n)))];
  const versions = versionIds.length === 0 ? [] : await q('policy_versions as v').join('policies as p', function j() { this.on('p.id', '=', 'v.policy_id').andOn('p.tenant_id', '=', 'v.tenant_id'); })
    .where('v.tenant_id', tenantId).whereIn('v.id', versionIds)
    .select('v.id', 'v.version', 'v.policy_id', 'p.name', q.raw("v.content->'sections'->'legacyAgent'->'removedApps' AS removed_apps"),
      q.raw("v.content->'sections'->'legacyAgent'->'kiosk' AS kiosk"),
      q.raw("v.content->'sections'->'legacyAgent'->'knox'->'uninstallBlocked' AS uninstall_blocked")) as
    Array<{ id: number; version: number; policy_id: number; name: string; removed_apps: unknown; kiosk: unknown; uninstall_blocked: unknown }>;
  const versionById = new Map(versions.map((v) => [Number(v.id), v]));
  const kioskOf = new Map<number, { enabled: boolean; tilePackages: string[] }>();
  for (const k of kioskRows) {
    const kiosk = versionById.get(Number(k.source_version_id))?.kiosk as { enabled?: unknown } | null | undefined;
    kioskOf.set(Number(k.device_id), { enabled: !!kiosk && kiosk.enabled === true, tilePackages: kioskTilePackages(kiosk) });
  }
  const blockedOf = new Map<number, Set<string>>();
  for (const g of guardRows) {
    if (g.setting_key !== KNOX_BLOCKED_KEY) continue;
    blockedOf.set(Number(g.device_id), uninstallBlockedSet(versionById.get(Number(g.source_version_id))?.uninstall_blocked));
  }

  const required = new Set((await q('device_effective_settings').where({ tenant_id: tenantId, removed: false }).whereIn('device_id', devIds)
    .whereIn('setting_key', names.map(agentRequiredAppKey)).select('device_id', 'setting_key') as Array<{ device_id: number; setting_key: string }>)
    .map((r) => `${Number(r.device_id)}|${r.setting_key.slice(AGENT_REQUIRED_APP_KEY_PREFIX.length, -1)}`));
  const apps = await q('device_apps').where({ tenant_id: tenantId, source: 'agent_report' }).whereIn('device_id', devIds).whereIn('identifier', names)
    .select('device_id', 'identifier', 'name', 'short_version', 'version', 'is_system') as
    Array<{ device_id: number; identifier: string; name: string | null; short_version: string | null; version: string | null; is_system: boolean | null }>;
  const appOf = new Map(apps.map((a) => [`${Number(a.device_id)}|${a.identifier}`, a]));
  const cmds = await q('legacy_agent_commands').where({ tenant_id: tenantId }).whereIn('request_type', ['app.uninstall', 'app.install'])
    .whereIn('device_id', devIds).whereRaw("params->>'packageName' = ANY (?::text[])", [names])
    .select('id', 'device_id', 'request_type', 'actor', 'state', 'result_code', 'created_at', 'completed_at', q.raw("params->>'packageName' AS package_name")) as
    Array<Record<string, any>>;
  const uninstallsOf = new Map<string, RemovedAppCommandFact[]>();
  const installOpen = new Set<string>();
  for (const c of cmds) {
    const k = `${Number(c.device_id)}|${c.package_name}`;
    if (c.request_type === 'app.install') {
      if (OPEN_STATES.includes(c.state)) installOpen.add(k);
      continue;
    }
    const list = uninstallsOf.get(k) ?? [];
    list.push({
      id: String(c.id).toLowerCase(), actor: String(c.actor), state: c.state, resultCode: c.result_code ?? null,
      createdAt: ms(c.created_at) as number, completedAt: ms(c.completed_at),
    });
    uninstallsOf.set(k, list);
  }
  const frozen = await tenantFrozen(q, tenantId, 'legacy_agent');
  const privacySince = (await currentProfile(q, tenantId, 'corporate'))?.createdAt.getTime() ?? null;
  const appsLimited = (await legacyAgentPrivacyRulesFor(q, tenantId)).installedApps === 'managed_only';

  const pairs: RemovedPair[] = base.map(({ r, packageName }) => {
    const deviceId = Number(r.device_id);
    const k = `${deviceId}|${packageName}`;
    const v = versionById.get(Number(r.source_version_id));
    const app = appOf.get(k);
    const kiosk = kioskOf.get(deviceId);
    const installedApp = app ? { versionCode: app.short_version ?? null, versionName: app.version ?? null, label: app.name ?? null, system: app.is_system === true } : null;
    return {
      deviceId, packageName, availability: String(r.availability), unavailableReason: r.unavailable_reason ?? null,
      listed: Array.isArray(v?.removed_apps) && (v!.removed_apps as unknown[]).includes(packageName),
      policy: v ? { id: Number(v.policy_id), name: String(v.name), version: Number(v.version) } : null,
      installedApp,
      facts: {
        now, actor, required: required.has(k),
        protectedPackage: isReservedRemovedAppPackage(packageName, { kioskEnabled: kiosk?.enabled === true, tilePackages: kiosk?.tilePackages ?? [] }),
        uninstallBlocked: blockedOf.get(deviceId)?.has(packageName.toLowerCase()) === true,
        installed: installedApp ? { system: installedApp.system } : null, installOpen: installOpen.has(k),
        device: {
          adminActive: typeof r.admin_active === 'boolean' ? r.admin_active : null, lastPollAt: ms(r.last_poll_at),
          lastInventoryAt: ms(r.last_inventory_at), frozen, privacySince, appsLimited,
        },
        commands: uninstallsOf.get(k) ?? [],
      },
    };
  });
  return { now, frozen, appsLimited, pairs };
}

/** The packages of a Knox list uninstallBlocked as a version stores it (lower case: compared case-insensitively). */
export function uninstallBlockedSet(raw: unknown): Set<string> {
  return new Set(Array.isArray(raw) ? raw.filter((p): p is string => typeof p === 'string').map((p) => p.toLowerCase()) : []);
}

export interface RemovedEvaluated { pair: RemovedPair; d: RemovedAppDecision }

const gatedByMatrix = (d: RemovedAppDecision): boolean => d.state === 'due' || (d.state === 'skipped' && d.reason === 'stale_inventory');

/** The decision of each available pair still listed by its source version, the restrictions matrix applied. */
export async function evaluateRemoved(f: RemovedFacts, restricted: (ids: number[]) => Promise<Set<number>>): Promise<RemovedEvaluated[]> {
  const out: RemovedEvaluated[] = [];
  for (const p of f.pairs) {
    if (p.availability !== 'available' || !p.listed) continue;
    out.push({ pair: p, d: removedAppDecision(p.facts) });
  }
  const held = await restricted([...new Set(out.filter((e) => gatedByMatrix(e.d)).map((e) => e.pair.deviceId))]);
  for (const e of out) {
    if (gatedByMatrix(e.d) && held.has(e.pair.deviceId)) e.d = { ...e.d, state: 'skipped', reason: 'restricted' };
  }
  return out;
}

/** The console view of the apps to remove of the pairs of `f` (one device), by package name. */
export function removedAppViews(f: RemovedFacts, evaluated: RemovedEvaluated[]): LegacyAgentRemovedAppView[] {
  const byPair = new Map(evaluated.map((e) => [e.pair, e.d]));
  return f.pairs.filter((p) => p.availability !== 'available' || p.listed).map((p): LegacyAgentRemovedAppView => {
    const d = p.availability === 'available' ? byPair.get(p) ?? null : null;
    return {
      packageName: p.packageName, policy: p.policy, installed: p.installedApp,
      state: d?.state ?? 'skipped', reason: d ? d.reason : 'not_applicable', detail: d ? null : p.unavailableReason,
      attempts: d?.attempts ?? 0, maxAttempts: REMOVED_APPS_MAX_FAILURES,
      lastAttempt: d?.lastAttempt ? { ...d.lastAttempt, at: iso(d.lastAttempt.at) as string } : null,
      openCommandId: d?.openCommandId ?? null, nextAttemptAt: iso(d?.nextAttemptAt ?? null),
    };
  }).sort((a, b) => (a.packageName < b.packageName ? -1 : a.packageName > b.packageName ? 1 : 0));
}

/** The packages the bench removes on one device (pure over the facts): sorted, without duplicates. */
export function benchRemovedPackages(f: RemovedFacts, restricted: boolean): string[] {
  const out = new Set<string>();
  for (const p of f.pairs) {
    if (p.availability !== 'available' || !p.listed) continue;
    if (benchRemovedAppDecision({
      required: p.facts.required, protectedPackage: p.facts.protectedPackage, uninstallBlocked: p.facts.uninstallBlocked, frozen: f.frozen,
    }, restricted) === 'due') out.add(p.packageName);
  }
  return [...out].sort();
}

/**
 * The bench: the packages to remove beside a list of installs (never one of them: required wins). The removals never stand in the
 * way of the installs: a failed read (logged by the caller) answers nothing to remove, as a server before the field.
 */
export async function removedAppsBeside(items: ReadonlyArray<{ packageName: string }>, read: () => Promise<string[]>,
  onError: (err: unknown) => void): Promise<string[]> {
  try {
    const installed = new Set(items.map((a) => a.packageName));
    return (await read()).filter((p) => !installed.has(p));
  } catch (err) {
    onError(err);
    return [];
  }
}

// ── The pass ─────────────────────────────────────────────────────────────────

export interface RemovedAppsDeps {
  /** The job's actor (j:legacy-agent.required-apps). */
  actor: string;
  /** What the budget of the apps to remove still allows (removedAppsBudget, read under the tenant's lock). */
  budget: (trx: Knex.Transaction) => Promise<number>;
  /** The devices the restrictions matrix holds for legacy_agent.apps. */
  restricted: (ids: number[]) => Promise<Set<number>>;
  log: { info: (o: object, m: string) => void; warn: (o: object, m: string) => void };
}

export interface RemovedAppsOutput {
  pairs: number; absent: number; queuedOpen: number; awaitingInventory: number; due: number; queued: number; deferred: number;
  backoff: number; failed: number; enqueueFailed: number;
  skipped: Partial<Record<LegacyAgentRemovedAppReason, number>>;
  /** The devices whose inventory is too old to decide (the caller asks them for one, in its own transaction). */
  stale: number[];
}

/**
 * The uninstalls of a pass over a tenant (every device, or those given), in `trx` (the tenant's context, the advisory
 * lock of the job taken by the caller: the facts are read under it, the open commands included). Never throws for one
 * uninstall (savepoint, counted enqueueFailed).
 */
export async function reconcileRemovedApps(trx: Knex.Transaction, tenantId: number, deviceIds: number[] | undefined,
  deps: RemovedAppsDeps): Promise<RemovedAppsOutput> {
  const out: RemovedAppsOutput = {
    pairs: 0, absent: 0, queuedOpen: 0, awaitingInventory: 0, due: 0, queued: 0, deferred: 0, backoff: 0, failed: 0, enqueueFailed: 0, skipped: {}, stale: [],
  };
  const f = await loadRemovedFacts(trx, tenantId, deviceIds, deps.actor);
  if (f.pairs.length === 0) return out;
  const evaluated = await evaluateRemoved(f, deps.restricted);
  out.pairs = evaluated.length;
  for (const e of evaluated) {
    switch (e.d.state) {
      case 'absent': out.absent++; break;
      case 'queued': out.queuedOpen++; break;
      case 'awaiting_inventory': out.awaitingInventory++; break;
      case 'due': out.due++; break;
      case 'backoff': out.backoff++; break;
      case 'failed': out.failed++; break;
      case 'skipped': if (e.d.reason) out.skipped[e.d.reason] = (out.skipped[e.d.reason] ?? 0) + 1; break;
    }
  }
  out.stale = [...new Set(evaluated.filter((e) => e.d.state === 'skipped' && e.d.reason === 'stale_inventory').map((e) => e.pair.deviceId))];
  // Two policies never bring the same key twice to a device: one pair per device and package.
  const due = evaluated.filter((e) => e.d.state === 'due')
    .sort((a, b) => a.pair.deviceId - b.pair.deviceId || (a.pair.packageName < b.pair.packageName ? -1 : 1));
  if (due.length === 0 || f.frozen) return out;
  const budget = await deps.budget(trx);
  const chosen = due.slice(0, budget);
  out.deferred = due.length - chosen.length;
  const day = new Date().toISOString().slice(0, 10);
  const woken: number[] = [];
  for (const { pair } of chosen) {
    try {
      const o = await trx.transaction((sp) => legacyAgentCommands.enqueue(sp, {
        tenantId, requestType: 'app.uninstall', deviceIds: [pair.deviceId], params: { packageName: pair.packageName }, origin: 'system', actor: deps.actor,
        reason: `App ${pair.packageName} to remove by the policy ${JSON.stringify(pair.policy?.name ?? '')} (version ${pair.policy?.version ?? '?'})`.slice(0, 500),
        idempotencyKey: removedAppKey(pair.deviceId, pair.packageName, day),
      }));
      if (!o.replayed) {
        out.queued += o.targets;
        if (o.targets > 0 && !o.held) woken.push(pair.deviceId);
      }
    } catch (err) {
      out.enqueueFailed++;
      deps.log.warn({ tenantId, deviceId: pair.deviceId, message: (err as Error)?.message?.slice(0, 200) }, 'legacy agent: app to remove not queued');
    }
  }
  if (woken.length > 0) wakeAfterCommit(trx, tenantId, [...new Set(woken)]);
  if (out.deferred > 0) deps.log.info({ tenantId, deferred: out.deferred, budget }, 'legacy agent: apps to remove deferred by the per-run limit');
  if (out.failed > 0) deps.log.warn({ tenantId, pairs: out.failed }, 'legacy agent: apps to remove held after 3 failed uninstalls');
  return out;
}
