import { z } from 'zod';
import { config } from '../../config';
import { db } from '../../db';
import { asTenant } from '../../db/context';
import { allTenantIds, forEachTenant, withTenantTransaction } from '../../db/tenantContext';
import { withConfigurationLock } from '../policies/configLock';
import { JobError, registerJob, type JobHandle, type JobResult } from '../../jobs';
import { logger } from '../../utils/logger';
import { takeAdoptionSnapshot } from './adoption';
import { OS_CATALOG_SYNC_JOB, syncOsCatalog } from './catalog';
import { CAMPAIGN_STEP_JOB, runCampaignStep } from './stepRun';

// =============================================================================
// Queues of the OS update campaigns (P0-8 §4, T2, T3).
//   mdm.os-catalog.sync  platform, every 6 hours and at each start, exclusive: the catalog of Apple OS releases
//                        synchronized from GDMF (catalog.ts). In mode off or file (OS_CATALOG_MODE) the run does
//                        nothing and never reaches the network. A failed synchronization fails the run (job_status,
//                        the failing-job alert after 3 runs) once its code is recorded; the previous catalog is kept.
//   mdm.os-updates.adoption-snapshot         platform, daily at 01:10 UTC: one tenant job per tenant (key t:<id>).
//   mdm.os-updates.adoption-snapshot-tenant  the snapshot of the day (UTC) of one tenant (adoption.ts), idempotent: a
//                                            second run of the same day replaces the day's rows.
//   mdm.os-updates.tick           platform, every 5 minutes (T6; no job every minute: budget L3, C5): one
//                                 mdm.os-updates.campaign-step per campaign scheduled, running or paused, the tenants
//                                 listed by forEachTenant (each read in its own tenant's context).
//   mdm.os-updates.campaign-step  tenant, singletonKey campaign:<uuid>: one step of a campaign (stepRun.ts), under the
//                                 lock of the tenant's configuration; nothing while the tenant is frozen.
// =============================================================================

export const ADOPTION_SNAPSHOT_JOB = 'mdm.os-updates.adoption-snapshot';
export const ADOPTION_SNAPSHOT_TENANT_JOB = 'mdm.os-updates.adoption-snapshot-tenant';
export const OS_UPDATES_TICK_JOB = 'mdm.os-updates.tick';
const StepPayload = z.object({ tenantId: z.number().int().positive(), campaignUuid: z.string().uuid() }).strict();
let stepJob: JobHandle<z.infer<typeof StepPayload>> | null = null;

const empty = z.object({}).strict();
const TenantPayload = z.object({
  tenantId: z.number().int().positive(),
  /** The day of the snapshot (YYYY-MM-DD, UTC); the day of the run when absent. */
  day: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
}).strict();
let registered = false;
let tenantJob: JobHandle<z.infer<typeof TenantPayload>> | null = null;

export function registerOsUpdateJobs(): void {
  if (registered) return;
  registered = true;
  registerJob({
    name: OS_CATALOG_SYNC_JOB,
    scope: 'platform',
    description: 'Synchronize the catalog of Apple OS releases from GDMF (mode OS_CATALOG_MODE=gdmf only)',
    payload: empty,
    policy: 'exclusive',
    schedule: { cron: '23 */6 * * *', missed: 'skip' },
    runAtStart: true,
    deadLetter: false,                               // the next run in 6 hours does the work again
    retry: { limit: 1, delaySeconds: 300, backoff: false },
    timeoutSeconds: 120,
    handler: async (): Promise<JobResult> => {
      const r = await syncOsCatalog(config.osCatalog.mode);
      if (r.status === 'failed') throw new JobError(r.code, 'The OS catalog synchronization failed; the previous catalog is kept');
      if (r.status === 'skipped') return { output: { skipped: r.mode } };
      return { output: { groups: r.groups, upserted: r.upserted, withdrawn: r.withdrawn, restored: r.restored, rejected: r.rejected } };
    },
  });

  tenantJob = registerJob({
    name: ADOPTION_SNAPSHOT_TENANT_JOB,
    scope: 'tenant',
    description: 'Daily snapshot of the adoption of OS versions of one tenant',
    payload: TenantPayload,
    policy: 'exclusive',
    notify: true,
    pollSeconds: 60,
    deadLetter: false,                               // the next daily run takes the next snapshot
    retry: { limit: 2, delaySeconds: 300, backoff: true, maxDelaySeconds: 1_800 },
    timeoutSeconds: 300,
    handler: async (ctx): Promise<JobResult> => {
      const tenantId = ctx.payload.tenantId;
      const day = ctx.payload.day ?? new Date().toISOString().slice(0, 10);
      const rows = await withTenantTransaction(tenantId, ctx.dbActor, (trx) => takeAdoptionSnapshot(trx, tenantId, day));
      return { output: { day, buckets: rows.length, devices: rows.filter((r) => !r.bucket.startsWith('patch:')).reduce((s, r) => s + r.devices, 0) } };
    },
  });

  registerJob({
    name: ADOPTION_SNAPSHOT_JOB,
    scope: 'platform',
    description: 'Queue the daily snapshot of the adoption of OS versions of every tenant',
    payload: empty,
    policy: 'exclusive',
    schedule: { cron: '10 1 * * *', missed: 'skip' },
    notify: true,
    pollSeconds: 60,
    timeoutSeconds: 300,
    handler: async (ctx): Promise<JobResult> => {
      const day = new Date().toISOString().slice(0, 10);
      const ids = await allTenantIds();
      let queued = 0;
      let failed = 0;
      for (const tenantId of ids) {
        ctx.throwIfAborted();
        try {
          if (await tenantJob!.send({ tenantId, day }, { singletonKey: `t:${tenantId}`, tenantId })) queued++;
        } catch (err) {
          failed++;
          logger.warn({ tenantId, code: (err as { code?: unknown })?.code }, `${ADOPTION_SNAPSHOT_JOB}: tenant not queued`);
        }
      }
      if (failed > 0) throw new JobError('partial_failure', `${failed} tenant(s) not queued, ${queued} queued`);
      return { output: { day, tenants: ids.length, queued } };
    },
  });
  stepJob = registerJob({
    name: CAMPAIGN_STEP_JOB,
    scope: 'tenant',
    description: 'One step of an OS update campaign (start, membership, states, automatic pause and advance, completion)',
    payload: StepPayload,
    policy: 'exclusive',
    notify: true,
    pollSeconds: 30,
    deadLetter: false,                               // the next tick (5 minutes) does the step again
    retry: { limit: 1, delaySeconds: 60, backoff: false },
    timeoutSeconds: 300,
    handler: async (ctx): Promise<JobResult> => {
      const { tenantId, campaignUuid } = ctx.payload;
      const r = await asTenant(tenantId, ctx.dbActor, () => withConfigurationLock(tenantId,
        (trx) => runCampaignStep(trx, tenantId, campaignUuid, { job: { name: CAMPAIGN_STEP_JOB, requestId: ctx.requestId } })));
      return { output: { ...r } };
    },
  });

  registerJob({
    name: OS_UPDATES_TICK_JOB,
    scope: 'platform',
    description: 'Queue one step of every OS update campaign scheduled, running or paused',
    payload: empty,
    policy: 'exclusive',
    schedule: { cron: '*/5 * * * *', missed: 'skip' },
    notify: true,
    pollSeconds: 60,
    deadLetter: false,
    timeoutSeconds: 240,
    handler: async (ctx): Promise<JobResult> => {
      let queued = 0;
      let failed = 0;
      const tenants = await forEachTenant(ctx.dbActor, async (tenantId) => {
        ctx.throwIfAborted();
        const uuids = await db('os_update_campaigns').where({ tenant_id: tenantId }).whereIn('state', ['scheduled', 'running', 'paused'])
          .orderBy('id').pluck('uuid') as string[];
        for (const campaignUuid of uuids) {
          try {
            if (await stepJob!.send({ tenantId, campaignUuid: String(campaignUuid) }, { singletonKey: `campaign:${campaignUuid}`, tenantId })) queued++;
          } catch (err) {
            failed++;
            logger.warn({ tenantId, code: (err as { code?: unknown })?.code }, `${OS_UPDATES_TICK_JOB}: campaign step not queued`);
          }
        }
      });
      if (failed > 0 || tenants.failed > 0) throw new JobError('partial_failure', `${failed} campaign(s) and ${tenants.failed} tenant(s) not queued, ${queued} queued`);
      return { output: { tenants: tenants.ok, queued } };
    },
  });
}
