import type { Knex } from 'knex';
import type { OsCampaign, OsCampaignDeviceState } from '@obligarth/shared';
import { mdmCommands } from '../../apple/commands/bus';
import type { TargetFinalContext } from '../../apple/commands/targets';
import { requestComplianceEvaluation } from '../apple/requests';
import { deliveryModeOf } from './eligibility';
import { emitOsUpdateChangedAfterCommit } from './statusHook';
import { commandsDue, type CommandStepRow, type OsUpdateCommandPhase } from './step';

// =============================================================================
// The ScheduleOSUpdate fallback of the OS update campaigns (P0-8 T9, D-OSU-3; flag SCHEDULE_OS_UPDATE_FALLBACK in
// eligibility.ts). A supervised iOS 15 or 16 member (deliveryModeOf 'command', from devices.os_version at the time of
// the step: no column) receives no declaration (ddmProvider.ts serves iOS 17 and later only) but, from the campaign
// step (stepRun.ts), the commands commandsDue decides (step.ts): DownloadOnly when it enters the ring, then
// InstallForceRestart once its deadline is reached. Each is enqueued once per row and phase through the command bus
// (origin 'campaign', actor the step job), with the idempotency key osu:<campaign uuid>:<device id>:<phase>: an
// existing command of origin 'campaign' with that key is the idempotence (the bus also replays an earlier key).
// A device the bus sets aside (no longer supervised, unenrolled...) fails with reason command_refused.
// The final state of the command's target (onCampaignCommandFinal, hook of the command bus) updates the row:
//   acknowledged            scheduled → acknowledged (the device accepted the schedule);
//   error / rejected        the install command: failed / command_error (a refused download changes nothing, the
//                           install at the deadline decides);
//   expired                 the install command: failed / command_expired.
// The row becomes updated through the inventory (devices.os_version: stepRun.ts and the status hook).
// =============================================================================

export const CAMPAIGN_COMMAND_REQUEST_TYPE = 'ScheduleOSUpdate';
/** Commands enqueued by one step at most (the next tick sends the rest). */
const MAX_COMMANDS_PER_STEP = 500;
const KEY_RE = /^osu:([0-9a-f-]{36}):(\d+):(download|install)$/;
const OPEN: readonly OsCampaignDeviceState[] = ['scheduled', 'acknowledged', 'downloading', 'prepared', 'installing', 'overdue'];

export function campaignCommandKey(campaignUuid: string, deviceId: number, phase: OsUpdateCommandPhase): string {
  return `osu:${String(campaignUuid).toLowerCase()}:${deviceId}:${phase}`;
}

const INSTALL_ACTION: Record<OsUpdateCommandPhase, 'DownloadOnly' | 'InstallForceRestart'> = { download: 'DownloadOnly', install: 'InstallForceRestart' };

/** Enqueues the ScheduleOSUpdate commands due for the campaign's command members; the devices whose row changed. */
export async function enqueueDueCampaignCommands(trx: Knex.Transaction, tenantId: number, campaign: Pick<OsCampaign, 'uuid' | 'state' | 'enforcementWithdrawn' | 'targetVersion'> & { id: number },
  now: Date, actor: string): Promise<{ sent: number; failed: number[] }> {
  if (campaign.state !== 'running' || campaign.enforcementWithdrawn) return { sent: 0, failed: [] };
  const rows = await trx('os_update_campaign_devices as cd')
    .join('devices as d', function joinD() { this.on('d.id', '=', 'cd.device_id').andOn('d.tenant_id', '=', 'cd.tenant_id'); })
    .where({ 'cd.tenant_id': tenantId, 'cd.campaign_id': campaign.id, 'cd.active': true }).whereIn('cd.state', OPEN as string[])
    .whereNotNull('cd.deadline_local')
    .select('cd.device_id', 'cd.state', 'd.os_version', trx.raw(`to_char(cd.deadline_local, 'YYYY-MM-DD"T"HH24:MI:SS') AS deadline_local`)) as
    Array<{ device_id: number; state: OsCampaignDeviceState; os_version: string | null; deadline_local: string | null }>;
  const candidates = rows.filter((r) => deliveryModeOf(r.os_version) === 'command');
  if (!candidates.length) return { sent: 0, failed: [] };
  const keys = candidates.flatMap((r) => (['download', 'install'] as const).map((p) => campaignCommandKey(campaign.uuid, Number(r.device_id), p)));
  const existing = new Set<string>();
  for (let i = 0; i < keys.length; i += 1000) {
    const found = await trx('mdm_commands').where({ tenant_id: tenantId, origin: 'campaign' }).whereIn('idempotency_key', keys.slice(i, i + 1000))
      .select('idempotency_key') as Array<{ idempotency_key: string }>;
    found.forEach((f) => existing.add(f.idempotency_key));
  }
  const stepRows: CommandStepRow[] = candidates.map((r) => {
    const id = Number(r.device_id);
    const sent = new Set<OsUpdateCommandPhase>((['download', 'install'] as const).filter((p) => existing.has(campaignCommandKey(campaign.uuid, id, p))));
    return { deviceId: id, state: r.state, active: true, deadlineLocal: r.deadline_local, deliveryMode: 'command', sent };
  });
  const due = commandsDue(campaign, stepRows, now).slice(0, MAX_COMMANDS_PER_STEP);
  let sent = 0;
  const failed: number[] = [];
  for (const d of due) {
    const o = await mdmCommands.enqueue(trx, {
      tenantId, requestType: CAMPAIGN_COMMAND_REQUEST_TYPE, deviceIds: [d.deviceId], origin: 'campaign', actor,
      params: { productVersion: campaign.targetVersion, installAction: INSTALL_ACTION[d.phase] },
      idempotencyKey: campaignCommandKey(campaign.uuid, d.deviceId, d.phase),
    });
    if (o.commandIds.length) { sent += 1; continue; }
    if (o.refused.length) failed.push(d.deviceId);
  }
  if (failed.length) {
    await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: campaign.id, active: true })
      .whereRaw('device_id = ANY (?::int[])', [failed]).whereIn('state', OPEN as string[])
      .update({ state: 'failed', reason: 'command_refused', state_at: now });
  }
  return { sent, failed };
}

/** The hook of the command bus: the final state of a campaign's ScheduleOSUpdate target updates the device's row. */
export async function onCampaignCommandFinal(ctx: TargetFinalContext): Promise<void> {
  if (ctx.requestType !== CAMPAIGN_COMMAND_REQUEST_TYPE || ctx.state === 'cancelled') return;
  const { trx, tenantId, deviceId } = ctx;
  const cmd = await trx('mdm_commands').where({ tenant_id: tenantId, id: ctx.commandId, origin: 'campaign' })
    .first('idempotency_key') as { idempotency_key: string | null } | undefined;
  const m = KEY_RE.exec(cmd?.idempotency_key ?? '');
  if (!m || Number(m[2]) !== deviceId) return;
  const phase = m[3] as OsUpdateCommandPhase;
  const row = await trx('os_update_campaign_devices as cd')
    .join('os_update_campaigns as c', function joinC() { this.on('c.id', '=', 'cd.campaign_id').andOn('c.tenant_id', '=', 'cd.tenant_id'); })
    .where({ 'cd.tenant_id': tenantId, 'cd.device_id': deviceId, 'c.uuid': m[1] })
    .forUpdate('cd').first('cd.campaign_id', 'cd.state', 'cd.active') as { campaign_id: number; state: OsCampaignDeviceState; active: boolean } | undefined;
  if (!row || !row.active) return;
  let next: { state: OsCampaignDeviceState; reason: string | null } | null = null;
  if (ctx.state === 'acknowledged') {
    if (row.state === 'scheduled') next = { state: 'acknowledged', reason: null };
  } else if (phase === 'install' && (OPEN as readonly string[]).includes(row.state)) {
    next = { state: 'failed', reason: ctx.state === 'expired' ? 'command_expired' : 'command_error' };
  }
  const now = new Date();
  await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: row.campaign_id, device_id: deviceId })
    .update({ last_status_at: now, ...(next ? { state: next.state, reason: next.reason, state_at: now } : {}) });
  if (!next) return;
  await requestComplianceEvaluation(trx, tenantId, [deviceId]);
  emitOsUpdateChangedAfterCommit(trx, tenantId, [m[1]]);
}
