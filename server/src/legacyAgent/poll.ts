import type { Knex } from 'knex';
import {
  BENCH_OWNER_MIN_VERSION_CODE, LEGACY_AGENT_APPCONFIG_MIN_VERSION_CODE, LEGACY_AGENT_GRANT_MIN_VERSION_CODE, LEGACY_AGENT_POLICY_MIN_VERSION_CODE, LEGACY_AGENT_SCREENLOCK_MIN_VERSION_CODE,
  REMOTE_LEGACY_INJECT_ITEM,
} from '@obligarth/shared';
import { audit } from '../audit';
import { raiseInTx, resolveInTx } from '../apple/alerts/service';
import { tenantFrozen as frozenFor } from '../guard/frozen';
import { LEGACY_AGENT_ACTOR } from './actor';
import { agentConfigFor } from './agentConfig';
import { acknowledgeUpdates, applyResults, deliver, REMOTE_OPEN } from './commands';
import { instanceSettings } from './config';
import { markPolicyDelivered, markPolicyUndeliverable } from './policyDelivery';
import { recordPolicyReport } from './policyReport';
import { legacyAgentRemote } from './remoteBridge';
import { PolicyReport, PollBody } from './schemas';
import { logger } from '../utils/logger';
import { withAgentTransaction, type Satellite } from './session';
import { errorReply, type AgentIdentity, type Exchange, type Reply } from './surface';
import { writeStatusItems } from './status';
import { requestGroupEvaluation } from '../mdm/groups/triggers';
import { requestDeviceResolution } from '../mdm/policies/triggers';
import { recordStateSignalInTx } from '../integrations/obliwatch/signals';

/** The freeze of the queue of the bridge agent: the engine's, and apple-edge's mirror (decision PONT-R; guard/frozen.ts). */
const tenantFrozen = (trx: Knex.Transaction, tenantId: number): Promise<boolean> => frozenFor(trx, tenantId, 'legacy_agent');

// =============================================================================
// POST /agent/v1/poll (docs: agent-pont-android §4.5, RS-2, RS-3): in one
// transaction of the tenant, the satellite locked and the sequence checked
// (session.ts): the state of the device (satellite, last contact, status
// items), the results (by rank), the events (audit, alerts), then the
// commands to deliver (commands.ts: nothing while the tenant is frozen). The
// remote session of the device (P0-15 §4.3, remoteBridge.ts): its row locked
// after the device's, its remote.open delivered only while it awaits it, the
// agent's result of it applied; the configuration follows the agent's version.
// An agent below legacy_agent_min_version_code gets 426 agentTooOld with the
// same body, whose commands are the erase, the lock, agent.update and
// inventory.refresh only (TOO_OLD_TYPES).
// An agent 1.3.0 or later (lot PONT-POL §8.4): its policy report checked apart
// (a refused one answers policyReport 'rejected', never a 400), recorded after
// the events; its policy marked delivered when the answer carries it in full.
// An older agent's poll writes nothing of the policies.
// An agent 1.4.0 (lot BANC §3.4) reports whether it owns the device: a change
// sets the management mode (device_owner / device_admin), is audited, resolves
// the device's policies and evaluates its dynamic groups again; a loss that no
// release explains raises legacy_agent.device_owner_lost. adbEnabled is copied.
// =============================================================================

/** What an agent below the minimum version still gets: its update, its inventory, and the erase and the lock (review
 *  F031: v0 types every agent knows; a lost or stolen phone that cannot update itself, without a licensed Knox, must
 *  still be erased or locked, never left with a command queued that it is never given). */
export const TOO_OLD_TYPES = ['device.wipe', 'device.lock', 'agent.update', 'inventory.refresh'] as const;

/** The versionName of an agent build from its versionCode (major × 10000 + minor × 100 + patch, the rule of
 *  agent-android/app/build.gradle.kts): the name set at enrollment would otherwise stay after a self update. */
export const versionNameOf = (code: number): string => `${Math.floor(code / 10_000)}.${Math.floor(code / 100) % 100}.${code % 100}`;

/** Lot BANC §3.4: the owner role reported by the agent, when it changed. A loss is a release when the agent says so
 *  (event device_owner_released) or when an agent.release of the device was acknowledged. */
async function applyOwnerRole(trx: Knex.Transaction, who: AgentIdentity, body: PollBody, sat: Satellite, now: Date): Promise<void> {
  const owner = body.status.deviceOwner;
  if (typeof owner !== 'boolean' || owner === (sat.device_owner === true)) return;
  const target = { type: 'device', id: String(who.deviceId), device: who.deviceId };
  const ctx = await audit.fromDbActor(LEGACY_AGENT_ACTOR, who.tenantId);
  await trx('legacy_agent_devices').where({ tenant_id: who.tenantId, device_id: who.deviceId })
    .update({ device_owner: owner, device_owner_since: owner ? now : null, updated_at: now });
  await trx('devices').where({ tenant_id: who.tenantId, id: who.deviceId, management_channel: 'legacy_agent' })
    .update({ management_mode: owner ? 'device_owner' : 'device_admin', updated_at: now });
  if (owner) {
    await audit.appendInTx(trx, { tenantId: who.tenantId, action: 'legacy_agent.device_owner_gained', target, details: { agentVersionCode: body.agent.versionCode } },
      ctx, { onFailure: 'spool' });
    await resolveInTx(trx, who.tenantId, 'legacy_agent.device_owner_lost', who.deviceId);
    // Obliwatch (lot L3): the owner role is back, D-MOB-MGMT-REMOVED of the device closed if it was open.
    await recordStateSignalInTx(trx, who.tenantId, who.deviceId, 'D-MOB-MGMT-REMOVED', 'cleared');
  } else {
    const released = body.events.some((e) => e.type === 'device_owner_released')
      || !!(await trx('legacy_agent_commands').where({ tenant_id: who.tenantId, device_id: who.deviceId, request_type: 'agent.release', state: 'acknowledged' }).first('id'));
    if (released) {
      await audit.appendInTx(trx, { tenantId: who.tenantId, action: 'legacy_agent.device_owner_released', target, details: {} }, ctx, { onFailure: 'spool' });
    } else {
      await audit.appendInTx(trx, { tenantId: who.tenantId, action: 'legacy_agent.device_owner_lost', target, details: { adminActive: body.status.adminActive } },
        ctx, { onFailure: 'spool' });
      await raiseInTx(trx, who.tenantId, 'legacy_agent.device_owner_lost', { discriminant: who.deviceId, navigateTo: `/legacy-agent?device=${who.deviceId}` });
    }
  }
  // The policies of the owner become applicable (or not), the dynamic groups on the mode are evaluated again.
  await requestDeviceResolution(trx, who.tenantId, [who.deviceId]);
  await requestGroupEvaluation(trx, who.tenantId, [who.deviceId]);
}

async function applyEvents(trx: Knex.Transaction, who: AgentIdentity, body: PollBody, sat: Satellite): Promise<void> {
  const ctx = await audit.fromDbActor(LEGACY_AGENT_ACTOR, who.tenantId);
  const target = { type: 'device', id: String(who.deviceId), device: who.deviceId };
  const disabled = body.events.some((e) => e.type === 'admin_disabled' || e.type === 'admin_disable_requested')
    || (sat.admin_active === true && body.status.adminActive === false);
  if (disabled) {
    await audit.appendInTx(trx, {
      tenantId: who.tenantId, action: 'legacy_agent.admin_disabled', target,
      details: { events: body.events.filter((e) => e.type.startsWith('admin_')).map((e) => e.type).slice(0, 5), adminActive: body.status.adminActive },
    }, ctx, { onFailure: 'spool' });
    if (!body.status.adminActive) {
      await raiseInTx(trx, who.tenantId, 'legacy_agent.admin_disabled', { discriminant: who.deviceId, navigateTo: `/legacy-agent?device=${who.deviceId}` });
    }
  }
  if (body.status.adminActive && sat.admin_active === false) {
    await resolveInTx(trx, who.tenantId, 'legacy_agent.admin_disabled', who.deviceId);
    // Obliwatch (lot L3): the administrator is back, D-MOB-MGMT-REMOVED of the device closed if it was open.
    await recordStateSignalInTx(trx, who.tenantId, who.deviceId, 'D-MOB-MGMT-REMOVED', 'cleared');
  }
  // Lot BANC §7.4: the shell opened a bench window (the Knox lock of the administrator lifted): always written down.
  for (const e of body.events.filter((x) => x.type === 'bench_window_opened').slice(0, 3)) {
    const d = (e.detail ?? {}) as Record<string, unknown>;
    await audit.appendInTx(trx, {
      tenantId: who.tenantId, action: 'legacy_agent.bench_window_opened', target,
      details: { phase: typeof d.phase === 'string' ? d.phase.slice(0, 20) : null, uid: typeof d.uid === 'number' ? d.uid : null, at: e.at ?? null },
    }, ctx, { onFailure: 'spool' });
  }
  if (body.status.knoxState === 'license_error' && sat.knox_state !== 'license_error') {
    await raiseInTx(trx, who.tenantId, 'legacy_agent.license_error', { discriminant: who.deviceId, navigateTo: `/legacy-agent?device=${who.deviceId}` });
  } else if (body.status.knoxState === 'licensed' && sat.knox_state === 'license_error') {
    await resolveInTx(trx, who.tenantId, 'legacy_agent.license_error', who.deviceId);
  }
}

export async function handlePoll(who: AgentIdentity, ex: Exchange, raw: Buffer): Promise<Reply> {
  let json: unknown;
  try { json = JSON.parse(raw.toString('utf8')); } catch { return errorReply(400, 'badRequest', 'Malformed JSON'); }
  const parsed = PollBody.safeParse(json);
  if (!parsed.success) return errorReply(400, 'badRequest', `Invalid body: ${parsed.error.issues[0]?.path.join('.') ?? ''}`.slice(0, 200));
  const body = parsed.data;
  const settings = await instanceSettings();
  // The remote session of the device (P0-15 §4.3): its remote.open delivered (awaiting /accept), its result applied;
  // the effects (console events, metrics) once the transaction committed.
  const remote = legacyAgentRemote()?.batch(who) ?? null;

  const reply = await withAgentTransaction(who, ex, async (trx, sat) => {
    const now = new Date();
    const serverTime = Math.floor(now.getTime() / 1000);
    const pollSeconds = sat.poll_seconds ?? settings.pollSeconds;
    const s = body.status;

    // 1. The state.
    await trx('legacy_agent_devices').where({ tenant_id: who.tenantId, device_id: who.deviceId }).update({
      last_poll_at: now, clock_offset_s: Math.max(-2_000_000_000, Math.min(2_000_000_000, serverTime - ex.ts)),
      admin_active: s.adminActive, knox_state: s.knoxState, agent_version_code: body.agent.versionCode,
      agent_version_name: versionNameOf(body.agent.versionCode), updated_at: now,
    });
    await trx('devices').where({ tenant_id: who.tenantId, id: who.deviceId }).update({ last_checkin_at: now, updated_at: now });
    await writeStatusItems(trx, who.tenantId, who.deviceId, now, {
      'agent.battery.level': s.batteryLevel ?? null,
      'agent.battery.charging': s.charging ?? null,
      'agent.storage.free': s.storageFreeBytes ?? null,
      'agent.network.type': s.network?.type ?? null,
      'agent.network.ip': s.network?.ip ?? null,
      'agent.admin.active': s.adminActive,
      'agent.knox.state': s.knoxState,
      // P0-15 §8: the measured capability of the control (agent 1.1.0 and later), only when the agent tells it.
      ...(typeof s.remoteInject === 'boolean' ? { [REMOTE_LEGACY_INJECT_ITEM]: s.remoteInject } : {}),
      // Lot BANC §3.4 (agent 1.4.0, device_owner_v1 announced): the owner role and ADB, only when the agent tells them.
      ...(typeof s.deviceOwner === 'boolean' ? { 'agent.owner.active': s.deviceOwner } : {}),
      ...(typeof s.adbEnabled === 'boolean' ? { 'agent.adb.enabled': s.adbEnabled } : {}),
    });
    if (typeof s.adbEnabled === 'boolean' && s.adbEnabled !== sat.adb_enabled) {
      await trx('legacy_agent_devices').where({ tenant_id: who.tenantId, device_id: who.deviceId }).update({ adb_enabled: s.adbEnabled });
    }
    await applyOwnerRole(trx, who, body, sat, now);
    // An agent updated across the first version of a family (agent:appconfig:<id>, 1.4.2; agent:screenLock, 1.5.3): its
    // settings of that family apply now (or no longer, after a downgrade), the resolution runs again.
    const crossed = (min: number): boolean => (Number(sat.agent_version_code) < min) !== (body.agent.versionCode < min);
    if (crossed(LEGACY_AGENT_APPCONFIG_MIN_VERSION_CODE) || crossed(LEGACY_AGENT_SCREENLOCK_MIN_VERSION_CODE) || crossed(LEGACY_AGENT_GRANT_MIN_VERSION_CODE)) {
      await requestDeviceResolution(trx, who.tenantId, [who.deviceId]);
    }
    await remote?.lock(trx);

    // 2. The results, then the events.
    const results = await applyResults(trx, who.tenantId, who.deviceId, body.results.map((r) => ({ ...r, detail: r.detail as Record<string, unknown> | undefined })));
    if (remote) for (const r of results.applied_rows) if (r.type === REMOTE_OPEN) await remote.resulted(trx, { commandId: r.id, status: r.status, code: r.code });
    await acknowledgeUpdates(trx, who.tenantId, who.deviceId, body.agent.versionCode);
    await applyEvents(trx, who, body, sat);
    const policyAgent = body.agent.versionCode >= LEGACY_AGENT_POLICY_MIN_VERSION_CODE;
    let policyReport: 'accepted' | 'rejected' | undefined;
    if (policyAgent && body.policy !== undefined) {
      const report = PolicyReport.safeParse(body.policy);
      const recorded = report.success ? await recordPolicyReport(trx, who.tenantId, who.deviceId, report.data, serverTime - ex.ts) : null;
      if (recorded !== null) {
        policyReport = 'accepted';
      } else if (report.success) {
        logger.warn({ tenantId: who.tenantId, deviceId: who.deviceId }, 'legacy agent: policy report refused (too large for its table)');
        policyReport = 'rejected';
      } else {
        logger.warn({ tenantId: who.tenantId, deviceId: who.deviceId, path: report.error.issues[0]?.path.join('.').slice(0, 80) ?? '' },
          'legacy agent: policy report refused');
        policyReport = 'rejected';
      }
    }

    // 3. The commands.
    const tooOld = settings.minVersionCode > 0 && body.agent.versionCode < settings.minVersionCode;
    const frozen = await tenantFrozen(trx, who.tenantId);
    const commands = await deliver(trx, who.tenantId, who.deviceId, {
      pollSeconds, frozen, ...(tooOld ? { onlyTypes: TOO_OLD_TYPES } : {}),
      ...(remote ? { admitRemote: (ids: string[]) => remote.delivering(trx, ids) } : {}),
    });
    const inventoryDue = !sat.last_inventory_at || sat.inventory_requested_at !== null
      || now.getTime() - new Date(sat.last_inventory_at).getTime() > settings.inventorySeconds * 1000;
    const conf = await agentConfigFor(trx, who.tenantId, { deviceId: who.deviceId, versionCode: body.agent.versionCode },
      body.agent.configVersion ?? null);
    if (policyAgent && conf.config) {
      if (conf.deliveredPolicyHash) await markPolicyDelivered(trx, who.tenantId, who.deviceId, conf.deliveredPolicyHash);
      // Only a secret of the policy itself: the Knox key alone never touches the policy's state.
      if (conf.policyDegraded) await markPolicyUndeliverable(trx, who.tenantId, who.deviceId);
    }
    // Lot BANC §6.5, §7.4: an enrolled agent 1.4.0 lifts the Knox lock of its administrator for the bench (prepare_owner)
    // only while the server allows it: an open conversion of this very device (planned by an approved station).
    const benchConvert = body.agent.versionCode >= BENCH_OWNER_MIN_VERSION_CODE
      && !!(await trx('bench_provisionings').where({ tenant_id: who.tenantId, device_id: who.deviceId, kind: 'convert', state: 'enrolled' }).first('id'));
    const out = {
      serverTime, pollSeconds, resultsAccepted: results.accepted, inventoryDue, commands, config: conf.config,
      ...(policyReport ? { policyReport } : {}), ...(benchConvert ? { benchConvert: true } : {}),
    };
    if (tooOld) return { status: 426, body: { success: false, error: 'This version of the agent is too old: update it', code: 'agentTooOld', ...out } };
    return { status: 200, body: out };
  });
  await remote?.flush();
  return reply;
}
