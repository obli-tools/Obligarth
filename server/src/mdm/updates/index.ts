import { OS_UPDATE_CAMPAIGN_ACTION } from '@obligarth/shared';
import { audit, registerAuditActions } from '../../audit';
import { registerDeclarationProvider } from '../../apple/ddm/engine';
import { registerStatusHook } from '../../apple/ddm/status';
import { registerRestrictableActions } from '../../services/restriction.service';
import { registerPublishKind } from '../policies/publish';
import { updatesDeclarationProvider } from './ddmProvider';
import { executeCampaignLaunch, executeRingStart } from './launch';
import { osUpdatesStatusHook } from './statusHook';
import { onTargetFinal } from '../../apple/commands/results';
import { onCampaignCommandFinal } from './scheduleFallback';
import { registerAuditResourceName } from '../../audit/read';
import { registerOsUpdateJobs } from './jobs';
import osUpdatesRoutes from './routes';
import { registerFreezeHandler } from '../../guard/catalog';
import { asTenant, currentDbContext, type DbActor } from '../../db/context';
import { withConfigurationLock } from '../policies/configLock';
import { pauseRunningCampaigns } from './lifecycle';
import { emitChanged } from './service';

// =============================================================================
// The OS update campaigns module (P0-8), registered by registerMdmModule; its console routes (osUpdatesRoutes) are
// mounted by createMdmRouter. registerOsUpdatesModule registers, once:
//   - the jobs (jobs.ts): the Apple OS catalog synchronization, the adoption snapshots, the campaign step;
//   - the audit actions os_update.* with their class, and the resource name os_update_campaign;
//   - the DDM declaration provider (ddmProvider.ts) and the DDM status hook (statusHook.ts) of the delivery;
//   - the command fallback: the final state of a campaign's ScheduleOSUpdate (scheduleFallback.ts);
//   - the restrictable action OS_UPDATE_CAMPAIGN_ACTION (floor 'sensitive') and the publish kinds
//     os_campaign_launch / os_campaign_ring_start executed after an approval (launch.ts);
//   - the freeze handler 'os-updates', which pauses the running campaigns of a frozen tenant (lifecycle.ts).
// The alerts os_catalog.stale / os_catalog.new_release (platform) and os_update.campaign_auto_paused /
// os_update.ring_awaiting_approval (tenant) are in the closed catalogue of apple/alerts/catalog.ts.
// =============================================================================

let registered = false;

export function registerOsUpdatesModule(): void {
  if (registered) return;
  registered = true;
  registerOsUpdateJobs();
  // Every action of the campaigns (P0-8 §4), declared at once (T4 writes created / updated / deleted; T5 the rest).
  registerAuditActions([
    { name: 'os_update.catalog_imported', criticality: 'standard', label: 'OS release catalog imported from a file' },
    { name: 'os_update.campaign_launched', criticality: 'critical', label: 'OS update campaign launched' },
    { name: 'os_update.ring_started', criticality: 'critical', label: 'Ring of an OS update campaign started' },
    { name: 'os_update.campaign_resumed', criticality: 'critical', label: 'OS update campaign resumed' },
    { name: 'os_update.campaign_created', criticality: 'standard', label: 'OS update campaign created' },
    { name: 'os_update.campaign_updated', criticality: 'standard', label: 'OS update campaign changed' },
    { name: 'os_update.campaign_deleted', criticality: 'standard', label: 'OS update campaign draft deleted' },
    { name: 'os_update.campaign_completed', criticality: 'standard', label: 'OS update campaign completed' },
    { name: 'os_update.device_excluded', criticality: 'standard', label: 'Device excluded from an OS update campaign' },
    { name: 'os_update.campaign_paused', criticality: 'protective', label: 'OS update campaign paused' },
    { name: 'os_update.campaign_halted', criticality: 'protective', label: 'OS update campaign stopped (enforcement withdrawn)' },
    { name: 'os_update.campaign_cancelled', criticality: 'protective', label: 'OS update campaign cancelled' },
  ]);
  registerAuditResourceName('os_update_campaign', 'os_update_campaigns');

  // T5, delivery (D-OSU-1): the campaign's declaration of each device of an active ring (before jobs.start(), as the
  // provider of the policies), and the state of the devices from what they report.
  registerDeclarationProvider(updatesDeclarationProvider);
  registerStatusHook(osUpdatesStatusHook);
  // T9 (D-OSU-3): the final state of a campaign's ScheduleOSUpdate (supervised iOS 15 and 16) updates the device's row.
  onTargetFinal('os-updates.command', onCampaignCommandFinal);
  // T5, guards (D-OSU-8; publishGuard.ts model): a step-up at least (the floor, no stored default), a second approver
  // beyond the thresholds; the approved requests are of the type mdm_policy_publish, executed as the requester.
  registerRestrictableActions([{ key: OS_UPDATE_CAMPAIGN_ACTION, label: 'Launch an OS update campaign or start a ring', category: 'MDM' }], {},
    { [OS_UPDATE_CAMPAIGN_ACTION]: { level: 'sensitive' } });
  registerPublishKind('os_campaign_launch', (x) => executeCampaignLaunch(x));
  registerPublishKind('os_campaign_ring_start', (x) => executeRingStart(x));

  // T6, the freeze (D-OSU-8): the running campaigns of a frozen tenant are paused (pause_reason tenant_frozen,
  // protective audit os_update.campaign_paused), never resumed by the unfreeze: an administrator resumes them (a
  // step-up). As a manual pause, the declarations stay served while paused (the devices keep their deadline): the
  // freeze stops the progression (new rings, latecomers), not the enforcement; an emergency stop (halt) withdraws it.
  registerFreezeHandler('os-updates', async (tenantId, frozen) => {
    if (!frozen) return 'nothing';
    const actor: DbActor = currentDbContext()?.actor ?? { type: 'job', name: 'actions.edge-freeze-sync' };
    const ctx = actor.type === 'user' ? await audit.fromDbActor(actor, tenantId) : audit.fromJob({ name: 'actions.edge-freeze-sync', requestId: 'freeze' });
    const uuids = await asTenant(tenantId, actor, () => withConfigurationLock(tenantId, (trx) => pauseRunningCampaigns(trx, tenantId, 'tenant_frozen', ctx),
      { unbounded: true }));
    if (uuids.length) emitChanged(tenantId, uuids);
    return uuids.length ? 'done' : 'nothing';
  });
}

export { osUpdatesRoutes };
