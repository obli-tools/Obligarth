import { createHash } from 'node:crypto';
import type { Knex } from 'knex';
import type { DeclarationProvider, DeclarationSpec } from '../../apple/ddm/engine';
import { ENFORCEMENT_DECLARATION_TYPE, MIN_ENFORCEMENT_VERSION } from './eligibility';

// =============================================================================
// The declaration provider of the OS update campaigns (P0-8 §4, T5; D-OSU-1): a device's active row of a campaign
// becomes one configuration com.apple.configuration.softwareupdate.enforcement.specific, obg.cfg.osu-<12 hex of
// sha256(campaign uuid)>, with its simple activation obg.act.osu-standard. Served only for a row active of a campaign
// running or paused without enforcement_withdrawn, of a started ring (active, or completed when the next ring started:
// its late devices keep their declaration, T6), in a state other than updated, ineligible,
// excluded or left, with a deadline. One indexed read (os_update_campaign_devices_one_active), no network.
// TargetLocalDateTime is the device's local time (no time zone), the deadline of the row.
// Never served to a device below iOS 17 (devices.os_version_num): a supervised iOS 15 or 16 member is delivered by the
// ScheduleOSUpdate fallback (T9, scheduleFallback.ts), not by a declaration it cannot apply.
// =============================================================================

export const UPDATES_PROVIDER = 'updates';
export const UPDATES_OWNS = /^obg\.(cfg|act)\.osu-/;
export const UPDATES_ACTIVATION = 'obg.act.osu-standard';
const SIMPLE_ACTIVATION = 'com.apple.activation.simple';
const NOT_SERVED = ['updated', 'ineligible', 'excluded', 'left'];

/** The identifier of the configuration of a campaign. */
export function campaignDeclarationId(campaignUuid: string): string {
  return `obg.cfg.osu-${createHash('sha256').update(String(campaignUuid).toLowerCase()).digest('hex').slice(0, 12)}`;
}

export interface ServedCampaign {
  uuid: string;
  targetVersion: string;
  targetBuild: string | null;
  detailsUrl: string | null;
  /** YYYY-MM-DDTHH:MM:SS, no time zone. */
  deadlineLocal: string;
}

const LOCAL_DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/;

/** The declarations of a campaign for a device (pure): the configuration and its activation; none without a deadline. */
export function campaignDeclarations(c: ServedCampaign): DeclarationSpec[] {
  if (!LOCAL_DATE_TIME.test(c.deadlineLocal)) return [];
  const identifier = campaignDeclarationId(c.uuid);
  const payload: DeclarationSpec['payload'] = { TargetOSVersion: c.targetVersion, TargetLocalDateTime: c.deadlineLocal };
  if (c.targetBuild) payload.TargetBuildVersion = c.targetBuild;
  if (c.detailsUrl) payload.DetailsURL = c.detailsUrl;
  return [
    { family: 'configuration', identifier, type: ENFORCEMENT_DECLARATION_TYPE, payload },
    { family: 'activation', identifier: UPDATES_ACTIVATION, type: SIMPLE_ACTIVATION, payload: { StandardConfigurations: [identifier] } },
  ];
}

/** The campaign served to a device, if any (one indexed read). */
export async function servedCampaign(trx: Knex | Knex.Transaction, tenantId: number, deviceId: number): Promise<ServedCampaign | null> {
  const row = await trx('os_update_campaign_devices as cd')
    .join('os_update_campaigns as c', function joinC() { this.on('c.id', '=', 'cd.campaign_id').andOn('c.tenant_id', '=', 'cd.tenant_id'); })
    .join('os_update_campaign_rings as r', function joinR() { this.on('r.id', '=', 'cd.ring_id').andOn('r.tenant_id', '=', 'cd.tenant_id'); })
    .join('devices as d', function joinD() { this.on('d.id', '=', 'cd.device_id').andOn('d.tenant_id', '=', 'cd.tenant_id'); })
    .where({ 'cd.tenant_id': tenantId, 'cd.device_id': deviceId, 'cd.active': true, 'c.enforcement_withdrawn': false })
    .whereRaw('(d.os_version_num IS NULL OR d.os_version_num >= ?)', [MIN_ENFORCEMENT_VERSION])
    .whereIn('r.state', ['active', 'completed']).whereIn('c.state', ['running', 'paused']).whereNotIn('cd.state', NOT_SERVED).whereNotNull('cd.deadline_local')
    .first('c.uuid', 'c.target_version', 'c.target_build', 'c.details_url',
      trx.raw(`to_char(cd.deadline_local, 'YYYY-MM-DD"T"HH24:MI:SS') AS deadline_local`)) as Record<string, string | null> | undefined;
  if (!row) return null;
  return {
    uuid: String(row.uuid), targetVersion: String(row.target_version), targetBuild: row.target_build ?? null,
    detailsUrl: row.details_url ?? null, deadlineLocal: String(row.deadline_local),
  };
}

export const updatesDeclarationProvider: DeclarationProvider = {
  name: UPDATES_PROVIDER,
  owns: UPDATES_OWNS,
  async declarationsFor(trx, ctx): Promise<DeclarationSpec[]> {
    const c = await servedCampaign(trx, ctx.tenantId, ctx.deviceId);
    return c ? campaignDeclarations(c) : [];
  },
};
