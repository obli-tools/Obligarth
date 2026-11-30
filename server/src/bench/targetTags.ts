import type { Knex } from 'knex';
import { audit } from '../audit';
import { requestGroupEvaluation } from '../mdm/groups/triggers';
import { requestDeviceResolution } from '../mdm/policies/triggers';

/** The tags of the target given to the device it prepares (30/11/2026, bench_station_targets.device_tags): added to
 *  devices.tags (never removed, the order kept, 50 at most as the console), as soon as the provisioning knows its
 *  device, in its transaction; the dynamic groups on the tags and the policies they carry follow (requestGroupEvaluation,
 *  then the resolution), so the bench installs the apps and grants of those policies. No tag added: nothing written. */
export async function applyTargetTags(trx: Knex.Transaction, tenantId: number, stationId: string, groupId: number, deviceId: number,
  provisioningId: string, ctx: Parameters<typeof audit.appendInTx>[2] | null): Promise<string[]> {
  const t = await trx('bench_station_targets').where({ station_id: stationId, tenant_id: tenantId, group_id: groupId })
    .first('device_tags') as { device_tags: string[] | null } | undefined;
  const wanted = Array.isArray(t?.device_tags) ? t!.device_tags.map(String).filter(Boolean) : [];
  if (wanted.length === 0) return [];
  const dev = await trx('devices').where({ tenant_id: tenantId, id: deviceId }).forUpdate().first('tags') as { tags: unknown } | undefined;
  if (!dev) return [];
  const current = Array.isArray(dev.tags) ? (dev.tags as unknown[]).map(String) : [];
  const added = wanted.filter((x) => !current.includes(x)).slice(0, Math.max(0, 50 - current.length));
  if (added.length === 0) return [];
  await trx('devices').where({ tenant_id: tenantId, id: deviceId }).update({ tags: JSON.stringify([...current, ...added]), updated_at: new Date() });
  if (ctx) {
    await audit.appendInTx(trx, {
      tenantId, action: 'bench.device_tagged', target: { type: 'device', id: String(deviceId), device: deviceId },
      details: { provisioningId, stationId, groupId, added },
    }, ctx, { onFailure: 'spool' });
  }
  await requestGroupEvaluation(trx, tenantId, [deviceId]);
  await requestDeviceResolution(trx, tenantId, [deviceId]);
  return added;
}
