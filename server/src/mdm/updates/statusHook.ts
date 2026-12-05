import type { Knex } from 'knex';
import { SocketEvents, type OsCampaignDeviceState } from '@obligarth/shared';
import type { StatusHook } from '../../apple/ddm/status';
import type { DeclarationStatus } from '../../apple/ddm/report';
import { afterCommit } from '../../db/afterCommit';
import { getIO } from '../../socket';
import { requestComplianceEvaluation } from '../apple/requests';
import { campaignDeclarationId, UPDATES_OWNS } from './ddmProvider';
import { declarationFact, installStateOf, nextDeviceState, TERMINAL_DEVICE_STATES, type DeclarationFact } from './deviceState';

// =============================================================================
// The status hook of the OS update campaigns (P0-8 §4, T5): in the transaction of a status report, the device's
// active row of a campaign follows what the device reports.
//   - onItemsChanged: softwareupdate.* or device.operating-system.version changed;
//   - onDeclarationStatus: the status of the campaign's declaration (obg.cfg.osu-… only).
// The facts are read again (device_status_items: softwareupdate.install-state, failure-reason; devices.os_version),
// the pure machine of deviceState.ts gives the state; when it changes, the compliance of the device is evaluated again
// and OS_UPDATE_CHANGED { campaignUuids } goes to the tenant's room once the transaction commits.
// =============================================================================

const ITEM_RE = /^(softwareupdate\.|device\.operating-system\.version$)/;

interface ActiveRow { campaign_id: number; uuid: string; target_version: string; state: OsCampaignDeviceState; reason: string | null }

const parse = (v: unknown): unknown => {
  if (typeof v !== 'string') return v;
  try { return JSON.parse(v); } catch { return v; }
};

/** OS_UPDATE_CHANGED to the tenant's room once `trx` commits (identifiers only); never throws. */
export function emitOsUpdateChangedAfterCommit(trx: Knex.Transaction, tenantId: number, uuids: string[]): void {
  if (!uuids.length) return;
  afterCommit(trx, () => {
    try { getIO().to(`tenant:${tenantId}`).emit(SocketEvents.OS_UPDATE_CHANGED, { campaignUuids: uuids }); } catch { /* no Socket.io here */ }
  });
}

/** Applies the facts of a device to its active row of a campaign; true when its state changed. */
export async function refreshDeviceState(trx: Knex.Transaction, tenantId: number, deviceId: number,
  declaration: DeclarationFact | null, statuses?: DeclarationStatus[]): Promise<boolean> {
  const row = await trx('os_update_campaign_devices as cd')
    .join('os_update_campaigns as c', function joinC() { this.on('c.id', '=', 'cd.campaign_id').andOn('c.tenant_id', '=', 'cd.tenant_id'); })
    .where({ 'cd.tenant_id': tenantId, 'cd.device_id': deviceId, 'cd.active': true })
    .forUpdate('cd')
    .first('cd.campaign_id', 'c.uuid', 'c.target_version', 'cd.state', 'cd.reason') as ActiveRow | undefined;
  if (!row || TERMINAL_DEVICE_STATES.has(row.state)) return false;
  let decl = declaration;
  if (statuses) {
    // Only the status of this campaign's configuration.
    const id = campaignDeclarationId(row.uuid);
    const s = statuses.find((x) => x.family === 'configuration' && x.identifier === id);
    if (!s) return false;
    decl = declarationFact(s);
  }
  const [items, device] = await Promise.all([
    trx('device_status_items').where({ tenant_id: tenantId, device_id: deviceId })
      .whereIn('item', ['softwareupdate.install-state', 'softwareupdate.failure-reason']).select('item', 'value') as Promise<Array<{ item: string; value: unknown }>>,
    trx('devices').where({ tenant_id: tenantId, id: deviceId }).first('os_version') as Promise<{ os_version: string | null } | undefined>,
  ]);
  const item = (name: string): unknown => parse(items.find((i) => i.item === name)?.value ?? null);
  const next = nextDeviceState({ state: row.state, reason: row.reason ?? null }, {
    declarationStatus: decl, installState: installStateOf(item('softwareupdate.install-state')),
    failureReason: item('softwareupdate.failure-reason') as string | null, osVersion: device?.os_version ?? null, targetVersion: row.target_version,
  });
  const now = new Date();
  const changed = next.state !== row.state || next.reason !== (row.reason ?? null);
  await trx('os_update_campaign_devices').where({ tenant_id: tenantId, campaign_id: row.campaign_id, device_id: deviceId }).update({
    last_status_at: now,
    ...(changed ? { state: next.state, reason: next.reason, state_at: now } : {}),
    ...(changed && next.state === 'updated' ? { updated_at_device: now } : {}),
  });
  if (!changed) return false;
  await requestComplianceEvaluation(trx, tenantId, [deviceId]);
  emitOsUpdateChangedAfterCommit(trx, tenantId, [String(row.uuid)]);
  return true;
}

export const osUpdatesStatusHook: StatusHook = {
  name: 'os-updates',
  async onItemsChanged(trx, tenantId, deviceId, items) {
    if (!items.some((i) => ITEM_RE.test(i))) return;
    await refreshDeviceState(trx, tenantId, deviceId, null);
  },
  async onDeclarationStatus(trx, tenantId, deviceId, statuses) {
    const mine = statuses.filter((s) => { UPDATES_OWNS.lastIndex = 0; return s.family === 'configuration' && UPDATES_OWNS.test(s.identifier); });
    if (!mine.length) return;
    await refreshDeviceState(trx, tenantId, deviceId, null, mine);
  },
};
