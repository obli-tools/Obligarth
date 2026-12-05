import { X509Certificate } from 'node:crypto';
import type { Knex } from 'knex';
import { z } from 'zod';
import { SocketEvents, type CredentialSan, type CredentialSubject, type JsonValue } from '@obligarth/shared';
import { raiseInTx, resolveInTx } from '../../apple/alerts/service';
import { mdmCommands } from '../../apple/commands/bus';
import { audit } from '../../audit';
import { afterCommit } from '../../db/afterCommit';
import type { DbActor } from '../../db/context';
import { withTenantTransaction } from '../../db/tenantContext';
import { defaultRuntime, JobError, registerJob, type JobContext, type JobHandle, type JobResult } from '../../jobs';
import { AppError } from '../../middleware/errorHandler';
import { getIO } from '../../socket';
import { logger } from '../../utils/logger';
import { vault } from '../../vault';
import { loadRenderContext, registerCredentialGate } from '../apple/artifacts';
import { CREDENTIAL_FAILED, CREDENTIAL_PENDING, registerCredentialDeliveryHooks } from '../apple/reconcile';
import { RenderError, renderVariables } from '../apple/variables';
import { registerCertificateListHook, type CertificateListHook } from '../inventory/ingestors';
import { lockDeviceRows, rollupConfigState } from '../policies/artifacts';
import { requestDeviceResolution } from '../policies/triggers';
import { PKI_ISSUANCE_FAILURES_PER_HOUR } from './alerts';
import { internalCaPort, isPkiCaError } from './caPort';
import { connectorRow, ndesChallengeOf, staticChallengeOf, type ConnectorRow } from './connectors';
import {
  CHALLENGE_SEND_MARGIN_MS, FAILURE_WINDOW_MS, INTERNAL_CHALLENGE_TTL_SECONDS, MAX_FAILURES_PER_DAY, NDES_CHALLENGE_TTL_MS,
  PREPARATIONS_PER_MINUTE, PRESENCE_DEFER_SECONDS, PRESENCE_GIVE_UP_MS, RATE_DEFER_SECONDS, afterFailure, certificateMatches,
  devicePresent, deviceFailureCode, needsPresence, preparationFailureCode, sanRecord,
} from './issuanceRules';
import { isCredentialSubject, renderSan, renderSubject } from './model';
import { NdesError } from './ndes';
import { SUPERSEDED_REVOKE_DELAY_SECONDS } from './revocationRules';
import { scheduleRevocation } from './revokeQueue';
import { challengeLocator } from './secrets';
import { assetDataOf, ddmIdentifierOf, PKI_ASSET_DEFAULT_TTL_MS, PKI_ASSET_OWNS, pkiAssetIdentifier } from './asset';
import type { DeclarationStatus } from '../../apple/ddm/report';
import { registerStatusHook } from '../../apple/ddm/status';
import { loadCredentialCompileFacts } from './compileFacts';
import { requestDdmRecompute } from '../../apple/ddm/engine';
import { assetTokenOf, storedTokenHash } from '../../surface/tokens';

// =============================================================================
// The issuance cycle of the credential templates on the profiles (lot P0-3,
// T5, §4.4 points 6 to 9, §4.6):
//   gate        the Apple provider's beforeRollup: a profile version citing a
//               template without a live issuance (ready, delivering, issued)
//               for its artifact_hash gets one 'preparing' (next generation)
//               and the job pki.issuance-prepare; the artifact waits
//               ('pending', credential_pending: install() sends nothing);
//   prepare     the job: subject and SAN rendered for the device, the
//               challenge asked of the connector (internal: apple-edge with the
//               device's enrollment_id; ndes: mscep_admin, only for a device
//               seen within 10 minutes; static: the connector's secret; none:
//               nothing), sealed in challenge_enc, state 'ready', the device
//               resolved again (its rendered hash now names the issuance, so
//               the store puts the artifact back to 'pending' without the
//               reason and the reconciliation sends it). 500 per minute and per
//               tenant at most: beyond, put off;
//   install     every installation carries a fresh single-use challenge: an
//               issuance already delivered or issued is never sent again, a
//               new one is prepared first (the older ones are superseded);
//   sent        the InstallProfile written: its ready issuances 'delivering';
//   final       acknowledged: an outside CA's certificate is looked for in a
//               targeted CertificateList (the internal CA's comes by the
//               outbox, apple/pki/handler.ts); error: 'failed' with the code
//               the device gave, prepared again at most 3 times within 24
//               hours, then the profile in error (credential_failed);
//   matching    a CertificateList certificate of the connector's CA, with the
//               subject rendered for the device, an identity, not older than
//               the sending: the issuance 'issued', its challenge erased, the
//               earlier generations superseded; those that were issued are
//               revoked 24 hours later (T6, P03-D9, mdm/pki/revocation.ts).
// Every transition tells the console (pki.issuance_changed, ids only). A
// challenge is never logged, never in an error, never stored but sealed.
// =============================================================================

export const PREPARE_QUEUE = 'pki.issuance-prepare';
const ACTOR = `j:${PREPARE_QUEUE}`;
const OPEN_STATES = ['preparing', 'ready', 'delivering', 'issued'] as const;
const NOT_DELIVERED = ['preparing', 'ready', 'delivering'] as const;
const CERT_LIST_WINDOW_MS = 10 * 60_000;
/** The CertificateList after the first read of a DDM asset of an outside CA: the time for the device to enroll. */
const ASSET_CERT_LIST_DELAY_SECONDS = 600;

const PreparePayload = z.object({ tenantId: z.number().int().positive(), issuanceId: z.string().uuid() }).strict();
type PreparePayloadT = z.infer<typeof PreparePayload>;
let prepareJob: JobHandle<PreparePayloadT> | null = null;

const parseJson = <T>(v: unknown, fallback: T): T => {
  if (v === null || v === undefined) return fallback;
  if (typeof v !== 'string') return v as T;
  try { return JSON.parse(v) as T; } catch { return fallback; }
};
const lower = (s: unknown): string => String(s).toLowerCase();

/** The console is told after the commit: ids only. */
export function emitChanged(trx: Knex.Transaction | null, tenantId: number, issuanceIds: string[], deviceIds: number[]): void {
  if (!issuanceIds.length) return;
  const run = (): void => {
    try { getIO().to(`tenant:${tenantId}`).emit(SocketEvents.PKI_ISSUANCE_CHANGED, { issuanceIds, deviceIds: [...new Set(deviceIds)] }); } catch { /* no Socket.io here */ }
  };
  if (trx) afterCommit(trx, run); else run();
}

/** Sends the preparation of an issuance (in trx when given). Nothing when the job runtime is not started (a test). */
async function sendPrepare(trx: Knex.Transaction | null, tenantId: number, issuanceId: string, startAfterSeconds?: number): Promise<void> {
  if (!prepareJob || !defaultRuntime.isStarted()) return;
  const opts = { tenantId, ...(startAfterSeconds ? { startAfter: startAfterSeconds } : {}) };
  try {
    if (trx) await prepareJob.sendInTx(trx, { tenantId, issuanceId }, opts);
    else await prepareJob.send({ tenantId, issuanceId }, opts);
  } catch (err) {
    if (trx) throw err;
    logger.warn({ tenantId, issuanceId, err: { message: (err as Error)?.message } }, 'pki: preparation not sent');
  }
}

/** The templates a stored artifact cites (mdm_artifacts.credential_refs). */
async function credentialRefsOf(trx: Knex.Transaction, tenantId: number, hash: string): Promise<string[]> {
  const r = await trx('mdm_artifacts').where({ tenant_id: tenantId, hash }).first('credential_refs') as { credential_refs: unknown } | undefined;
  const v = r?.credential_refs;
  if (Array.isArray(v)) return v.map(lower);
  if (typeof v === 'string') return v.replace(/[{}]/g, '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  return [];
}

/** A new issuance 'preparing' of the next generation for one template of a profile version of a device, and its
 *  preparation sent; the earlier ones never delivered are superseded. null: the template is not active. */
export async function createPreparing(trx: Knex.Transaction, tenantId: number, deviceId: number, templateId: string, artifactKey: string,
  artifactHash: string): Promise<string | null> {
  const res = await trx.raw(`
    INSERT INTO obligarth.credential_issuances (tenant_id, device_id, template_id, connector_id, artifact_key, artifact_hash, generation, state, delivered_via)
    SELECT t.tenant_id, d.id, t.id, t.connector_id, ?, ?,
           COALESCE((SELECT max(i.generation) FROM obligarth.credential_issuances i
                      WHERE i.tenant_id = t.tenant_id AND i.device_id = d.id AND i.template_id = t.id AND i.artifact_key = ?), 0) + 1,
           'preparing', ?
      FROM obligarth.credential_templates t
      JOIN obligarth.devices d ON d.tenant_id = t.tenant_id AND d.id = ?
     WHERE t.tenant_id = ? AND t.id = ? AND t.state = 'active'
    RETURNING id, generation`, [artifactKey, artifactHash, artifactKey, ddmIdentifierOf(artifactKey) !== null ? 'ddm' : 'profile', deviceId, tenantId, templateId]) as { rows: Array<{ id: string; generation: number }> };
  const row = res.rows[0];
  if (!row) return null;
  const id = lower(row.id);
  const superseded = await supersede(trx, tenantId, id, [...NOT_DELIVERED]);
  await sendPrepare(trx, tenantId, id);
  emitChanged(trx, tenantId, [id, ...superseded], [deviceId]);
  return id;
}

/** The issuances of the same device, template and profile of an earlier generation than `issuanceId`, in `states`,
 *  become 'superseded' (their challenge erased). Returns their ids. */
async function supersede(trx: Knex.Transaction, tenantId: number, issuanceId: string, states: readonly string[]): Promise<string[]> {
  return (await supersedeRows(trx, tenantId, issuanceId, states)).map((r) => r.id);
}

async function supersedeRows(trx: Knex.Transaction, tenantId: number, issuanceId: string, states: readonly string[]):
  Promise<Array<{ id: string; certified: boolean }>> {
  const res = await trx.raw(`
    UPDATE obligarth.credential_issuances o
       SET state = 'superseded', state_at = now(), superseded_by = n.id, challenge_enc = NULL, challenge_expires_at = NULL
      FROM obligarth.credential_issuances n
     WHERE n.tenant_id = ? AND n.id = ?
       AND o.tenant_id = n.tenant_id AND o.device_id = n.device_id AND o.template_id = n.template_id
       AND o.artifact_key = n.artifact_key AND o.generation < n.generation AND o.state = ANY (?::text[])
    RETURNING o.id, o.cert_sha256`, [tenantId, issuanceId, [...states]]) as { rows: Array<{ id: string; cert_sha256: string | null }> };
  return res.rows.map((r) => ({ id: lower(r.id), certified: !!r.cert_sha256 }));
}

/** Once an issuance is issued, the earlier generations (issued included) are superseded: called by the outbox handler
 *  of the internal CA (apple/pki/index.ts) and by the matching of a CertificateList. */
export async function supersedeEarlier(trx: Knex.Transaction, tenantId: number, issuanceId: string): Promise<string[]> {
  const rows = await supersedeRows(trx, tenantId, issuanceId, OPEN_STATES);
  const ids = rows.map((r) => r.id);
  // A certificate the device held is revoked once the new one has had time to take its place (P03-D9).
  await scheduleRevocation(trx, tenantId, rows.filter((r) => r.certified).map((r) => r.id), 'superseded', SUPERSEDED_REVOKE_DELAY_SECONDS);
  if (ids.length) {
    const d = await trx('credential_issuances').where({ tenant_id: tenantId, id: issuanceId }).first('device_id') as { device_id: number } | undefined;
    emitChanged(trx, tenantId, ids, d ? [Number(d.device_id)] : []);
  }
  return ids;
}

type Verdict = 'go' | 'wait' | 'failed';
const worst = (a: Verdict, b: Verdict): Verdict => (a === 'failed' || b === 'failed' ? 'failed' : a === 'wait' || b === 'wait' ? 'wait' : 'go');

/**
 * What a profile version of a device needs before it is sent. mode 'gate' (the resolution): an issuance ready,
 * delivering or issued for this version is enough (a reinstallation is the reconciliation's); 'install' (just before
 * the InstallProfile): only a ready issuance whose challenge is not about to expire. Otherwise one is prepared, unless
 * the template failed MAX_FAILURES_PER_DAY times within 24 hours for this profile ('failed').
 */
async function ensureIssuances(trx: Knex.Transaction, tenantId: number, deviceId: number, artifactKey: string, artifactHash: string,
  templateIds: readonly string[], mode: 'gate' | 'install', now = new Date()): Promise<Verdict> {
  if (!templateIds.length) return 'go';
  const rows = await trx('credential_issuances').where({ tenant_id: tenantId, device_id: deviceId, artifact_key: artifactKey })
    .whereIn('template_id', [...templateIds]).whereIn('state', [...OPEN_STATES])
    .select('id', 'template_id', 'artifact_hash', 'generation', 'state', 'challenge_expires_at') as
    Array<{ id: string; template_id: string; artifact_hash: string; generation: number; state: string; challenge_expires_at: Date | null }>;
  const failures = await recentFailures(trx, tenantId, deviceId, artifactKey, templateIds, now);
  let verdict: Verdict = 'go';
  for (const t of templateIds) {
    const latest = rows.filter((r) => lower(r.template_id) === t && String(r.artifact_hash).trim() === artifactHash)
      .sort((a, b) => Number(b.generation) - Number(a.generation))[0];
    if (latest) {
      if (latest.state === 'preparing') {
        // Its job may have been lost (dead letter, a restart): sent again, the job checks the state under a lock.
        await sendPrepare(trx, tenantId, lower(latest.id));
        verdict = worst(verdict, 'wait');
        continue;
      }
      if (mode === 'gate') continue;
      const fresh = !latest.challenge_expires_at || new Date(latest.challenge_expires_at).getTime() - now.getTime() >= CHALLENGE_SEND_MARGIN_MS;
      if (latest.state === 'ready' && fresh) continue;
    }
    if ((failures.get(t) ?? 0) >= MAX_FAILURES_PER_DAY) { verdict = 'failed'; continue; }
    const id = await createPreparing(trx, tenantId, deviceId, t, artifactKey, artifactHash);
    verdict = worst(verdict, id ? 'wait' : 'failed');
  }
  return verdict;
}

/** Failed issuances per template of one profile of a device within the failure window. */
async function recentFailures(trx: Knex.Transaction, tenantId: number, deviceId: number, artifactKey: string, templateIds: readonly string[],
  now: Date): Promise<Map<string, number>> {
  const rows = await trx('credential_issuances').where({ tenant_id: tenantId, device_id: deviceId, artifact_key: artifactKey, state: 'failed' })
    .whereIn('template_id', [...templateIds]).where('state_at', '>', new Date(now.getTime() - FAILURE_WINDOW_MS))
    .groupBy('template_id').select('template_id', trx.raw('count(*)::int AS n')) as Array<{ template_id: string; n: number }>;
  return new Map(rows.map((r) => [lower(r.template_id), Number(r.n)]));
}

/** Puts a profile row of a device in a state, for one desired version only (the row moved on: left alone). */
async function setArtifact(trx: Knex.Transaction, tenantId: number, deviceId: number, artifactKey: string, artifactHash: string,
  state: 'pending' | 'error', reason: string): Promise<boolean> {
  const n = await trx('device_artifacts').where({ tenant_id: tenantId, device_id: deviceId, artifact_key: artifactKey })
    .whereRaw('btrim(desired_hash) = ?', [artifactHash])
    .whereRaw('NOT (state = ? AND state_reasons = ?::jsonb)', [state, JSON.stringify([reason])])
    .update({ state, state_reasons: JSON.stringify([reason]), state_at: new Date() });
  return Number(n) > 0;
}

// ── Gate (beforeRollup of the Apple provider) ────────────────────────────────────────────

export async function credentialGate(trx: Knex.Transaction, tenantId: number, deviceIds: number[]): Promise<void> {
  if (!deviceIds.length) return;
  const res = await trx.raw(`
    SELECT da.device_id, da.artifact_key, da.channel, da.state_reasons, btrim(da.desired_hash) AS hash, ma.credential_refs
      FROM obligarth.device_artifacts da
      JOIN obligarth.mdm_artifacts ma ON ma.tenant_id = da.tenant_id AND ma.hash = da.desired_hash
     WHERE da.tenant_id = ? AND da.device_id = ANY (?::int[]) AND da.channel IN ('profile', 'ddm') AND da.state = 'pending'
       AND cardinality(ma.credential_refs) > 0
     ORDER BY da.device_id, da.artifact_key`, [tenantId, deviceIds]) as
    { rows: Array<{ device_id: number; artifact_key: string; channel: string; state_reasons: unknown; hash: string; credential_refs: unknown }> };
  const failedDevices = new Set<number>();
  const ddmDevices = new Set<number>();
  for (const r of res.rows) {
    const refs = (Array.isArray(r.credential_refs) ? r.credential_refs : String(r.credential_refs ?? '').replace(/[{}]/g, '').split(','))
      .map((x) => String(x).trim().toLowerCase()).filter(Boolean);
    const verdict = await ensureIssuances(trx, tenantId, Number(r.device_id), r.artifact_key, r.hash, refs, 'gate');
    if (verdict === 'wait') await setArtifact(trx, tenantId, Number(r.device_id), r.artifact_key, r.hash, 'pending', CREDENTIAL_PENDING);
    // A declaration (lot P0-3, T9) is served once its issuance is ready: its asset is in the set from then on. The reason
    // is lifted here (a declaration's rendered hash does not follow its issuance) and the set of the device computed again.
    if (verdict === 'go' && r.channel === 'ddm' && parseJson<unknown[]>(r.state_reasons, []).includes(CREDENTIAL_PENDING)) {
      await trx('device_artifacts').where({ tenant_id: tenantId, device_id: Number(r.device_id), artifact_key: r.artifact_key })
        .update({ state_reasons: '[]', state_at: new Date() });
      ddmDevices.add(Number(r.device_id));
    }
    if (verdict === 'failed' && await setArtifact(trx, tenantId, Number(r.device_id), r.artifact_key, r.hash, 'error', CREDENTIAL_FAILED)) {
      failedDevices.add(Number(r.device_id));
    }
  }
  if (failedDevices.size) await rollupConfigState(trx, [...failedDevices]);
  if (ddmDevices.size) await requestDdmRecompute(trx, tenantId, { deviceIds: [...ddmDevices] });
}

// ── Delivery hooks (the reconciliation, reconcile.ts) ───────────────────────────────────

async function beforeInstall(trx: Knex.Transaction, tenantId: number, deviceId: number, artifactKey: string, desiredHash: string): Promise<Verdict> {
  const refs = await credentialRefsOf(trx, tenantId, desiredHash);
  return ensureIssuances(trx, tenantId, deviceId, artifactKey, desiredHash, refs, 'install');
}

async function sent(trx: Knex.Transaction, tenantId: number, deviceId: number, artifactKey: string, desiredHash: string): Promise<void> {
  const rows = await trx('credential_issuances')
    .where({ tenant_id: tenantId, device_id: deviceId, artifact_key: artifactKey, artifact_hash: desiredHash, state: 'ready' })
    .update({ state: 'delivering', state_at: new Date() }).returning('id') as Array<{ id: string } | string>;
  emitChanged(trx, tenantId, rows.map((r) => lower(typeof r === 'object' ? r.id : r)), [deviceId]);
}

interface DeliveringRow { id: string; template_id: string; connector_id: string; kind: string }

async function deliveringOf(trx: Knex.Transaction, tenantId: number, deviceId: number, artifactKey: string, artifactHash: string): Promise<DeliveringRow[]> {
  return await trx('credential_issuances as i')
    .join('pki_connectors as c', function joinConnector() { this.on('c.id', '=', 'i.connector_id').andOn('c.tenant_id', '=', 'i.tenant_id'); })
    .where({ 'i.tenant_id': tenantId, 'i.device_id': deviceId, 'i.artifact_key': artifactKey, 'i.artifact_hash': artifactHash, 'i.state': 'delivering' })
    .forUpdate('i').select('i.id', 'i.template_id', 'i.connector_id', 'c.kind') as DeliveringRow[];
}

async function final(trx: Knex.Transaction, tenantId: number, deviceId: number, artifactKey: string, artifactHash: string,
  outcome: 'acknowledged' | 'error', codes: string[]): Promise<void> {
  const rows = await deliveringOf(trx, tenantId, deviceId, artifactKey, artifactHash);
  if (!rows.length) return;
  if (outcome === 'acknowledged') {
    // The certificate of an outside CA is only known from the device: a targeted CertificateList, one per window.
    // An EST connector is reported by apple-edge (its outbox, as the internal CA): no CertificateList needed.
    if (rows.some((r) => r.kind === 'scep_external')) await requestCertificateList(trx, tenantId, deviceId);
    return;
  }
  await failIssuances(trx, tenantId, deviceId, rows.map((r) => ({ id: lower(r.id), templateId: lower(r.template_id), connectorId: lower(r.connector_id) })),
    deviceFailureCode(codes), { artifactKey, artifactHash, followUp: true });
}

async function requestCertificateList(trx: Knex.Transaction, tenantId: number, deviceId: number, delaySeconds = 0): Promise<void> {
  try {
    await mdmCommands.enqueue(trx, {
      tenantId, requestType: 'CertificateList', deviceIds: [deviceId], origin: 'policy', actor: ACTOR,
      idempotencyKey: `pki:${deviceId}:certlist:${Math.floor(Date.now() / CERT_LIST_WINDOW_MS)}`,
      ...(delaySeconds > 0 ? { delaySeconds } : {}),
    });
  } catch (err) {
    if (!(err instanceof AppError)) throw err;
  }
}

// ── DDM credential assets: what the device reports of them ───────────────────────────────

/** The failure code of an asset the device reports invalid: 'ddm:' and its first reason code, else ddm_asset_invalid. */
export function assetFailureCode(reasons: unknown[] | null): string {
  for (const r of reasons ?? []) {
    const code = r && typeof r === 'object' && !Array.isArray(r) ? (r as Record<string, unknown>).code : null;
    if (typeof code === 'string' && /^[A-Za-z0-9._-]{1,59}$/.test(code)) return `ddm:${code}`;
  }
  return 'ddm_asset_invalid';
}

/**
 * The status hook of the credential assets (P0-3 criterion 8, DDM side): an asset obg.ast.pki-* the device reports
 * invalid fails the issuance it carries (its code), then the same bounded retry as a profile (prepared again, or after
 * MAX_FAILURES_PER_DAY within 24 hours the configuration in error, credential_failed). Only an issuance 'delivering'
 * (its data read by the device, so the device holds its declaration) is failed: a status still about the previous
 * generation never fails the next one, still 'ready'.
 */
export async function onPkiAssetStatus(trx: Knex.Transaction, tenantId: number, deviceId: number, statuses: DeclarationStatus[]): Promise<void> {
  const invalid = new Map(statuses.filter((s) => s.family === 'asset' && s.valid === 'invalid' && PKI_ASSET_OWNS.test(s.identifier))
    .map((s) => [s.identifier, s]));
  if (!invalid.size) return;
  const any = await trx('credential_issuances').where({ tenant_id: tenantId, device_id: deviceId, delivered_via: 'ddm', state: 'delivering' }).first('id');
  if (!any) return;
  await lockDeviceRows(trx, tenantId, [deviceId]);
  const rows = await trx('credential_issuances')
    .where({ tenant_id: tenantId, device_id: deviceId, delivered_via: 'ddm', state: 'delivering' })
    .forUpdate().select('id', 'template_id', 'connector_id', 'artifact_key', 'artifact_hash') as
    Array<{ id: string; template_id: string; connector_id: string; artifact_key: string; artifact_hash: string }>;
  const groups = new Map<string, { artifactKey: string; artifactHash: string; code: string; rows: Array<{ id: string; templateId: string; connectorId: string }> }>();
  for (const r of rows) {
    const configuration = ddmIdentifierOf(r.artifact_key);
    const status = configuration === null ? undefined : invalid.get(pkiAssetIdentifier(configuration, lower(r.template_id)));
    if (!status) continue;
    const code = assetFailureCode(status.reasons);
    const k = `${r.artifact_key}|${String(r.artifact_hash).trim()}|${code}`;
    const g = groups.get(k) ?? { artifactKey: r.artifact_key, artifactHash: String(r.artifact_hash).trim(), code, rows: [] };
    g.rows.push({ id: lower(r.id), templateId: lower(r.template_id), connectorId: lower(r.connector_id) });
    groups.set(k, g);
  }
  for (const g of groups.values()) {
    await failIssuances(trx, tenantId, deviceId, g.rows, g.code, { artifactKey: g.artifactKey, artifactHash: g.artifactHash, followUp: true });
  }
}

/**
 * The first read of the data of a DDM asset (surface /asset/<token>): for an outside SCEP CA the certificate is only known
 * from the device, so a targeted CertificateList about ten minutes later (the time for the device to enroll), within the
 * same limit of one per window as the profiles' (one idempotency key per CERT_LIST_WINDOW_MS).
 */
export async function onAssetFirstRead(trx: Knex.Transaction, tenantId: number, deviceId: number, connectorId: string): Promise<void> {
  const c = await trx('pki_connectors').where({ tenant_id: tenantId, id: connectorId }).first('kind') as { kind: string } | undefined;
  if (c?.kind === 'scep_external') await requestCertificateList(trx, tenantId, deviceId, ASSET_CERT_LIST_DELAY_SECONDS);
}

/**
 * Issuances of one profile of a device fail with a code (their challenge erased). With followUp, for each template:
 * prepared again, or after MAX_FAILURES_PER_DAY within 24 hours the profile in error (credential_failed); the alert
 * pki.issuance_failures is evaluated for their connectors. The device row must be locked by the caller.
 */
async function failIssuances(trx: Knex.Transaction, tenantId: number, deviceId: number,
  rows: Array<{ id: string; templateId: string; connectorId: string }>, code: string,
  o: { artifactKey: string; artifactHash: string; followUp: boolean }): Promise<void> {
  if (!rows.length) return;
  const now = new Date();
  const failed = await trx('credential_issuances').where({ tenant_id: tenantId }).whereIn('id', rows.map((r) => r.id))
    .whereIn('state', [...NOT_DELIVERED])
    .update({ state: 'failed', state_at: now, failure_code: code.slice(0, 64), challenge_enc: null, challenge_expires_at: null })
    .returning('id') as Array<{ id: string } | string>;
  const failedIds = failed.map((r) => lower(typeof r === 'object' ? r.id : r));
  emitChanged(trx, tenantId, failedIds, [deviceId]);
  for (const c of [...new Set(rows.filter((r) => failedIds.includes(r.id)).map((r) => r.connectorId))]) await evaluateFailureAlert(trx, tenantId, c, now);
  if (!o.followUp || !failedIds.length) return;
  const templates = [...new Set(rows.filter((r) => failedIds.includes(r.id)).map((r) => r.templateId))];
  const counts = await recentFailures(trx, tenantId, deviceId, o.artifactKey, templates, now);
  let giveUp = false;
  for (const t of templates) {
    if (afterFailure(counts.get(t) ?? 1) === 'give_up') { giveUp = true; continue; }
    await createPreparing(trx, tenantId, deviceId, t, o.artifactKey, o.artifactHash);
  }
  const changed = giveUp
    ? await setArtifact(trx, tenantId, deviceId, o.artifactKey, o.artifactHash, 'error', CREDENTIAL_FAILED)
    : await setArtifact(trx, tenantId, deviceId, o.artifactKey, o.artifactHash, 'pending', CREDENTIAL_PENDING);
  if (changed) await rollupConfigState(trx, [deviceId]);
}

/** pki.issuance_failures: more than PKI_ISSUANCE_FAILURES_PER_HOUR issuances of a connector failed within the hour. */
async function evaluateFailureAlert(trx: Knex.Transaction, tenantId: number, connectorId: string, now: Date): Promise<void> {
  const r = await trx('credential_issuances').where({ tenant_id: tenantId, connector_id: connectorId, state: 'failed' })
    .where('state_at', '>', new Date(now.getTime() - 3600_000)).first(trx.raw('count(*)::int AS n')) as { n: number } | undefined;
  const count = Number(r?.n ?? 0);
  try {
    if (count > PKI_ISSUANCE_FAILURES_PER_HOUR) {
      const c = await trx('pki_connectors').where({ tenant_id: tenantId, id: connectorId }).first('label') as { label: string } | undefined;
      await raiseInTx(trx, tenantId, 'pki.issuance_failures', { discriminant: connectorId, params: { label: c?.label ?? '', count } });
    }
  } catch (err) {
    logger.warn({ tenantId, connectorId, err: { message: (err as Error)?.message } }, 'pki: alert pki.issuance_failures not raised');
  }
}

// ── Matching a CertificateList (outside CA) ──────────────────────────────────────────────

const PEM_RE = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
function caSubjectsOf(chainPem: string | null): string[] {
  const out: string[] = [];
  for (const m of String(chainPem ?? '').matchAll(PEM_RE)) {
    try { out.push(new X509Certificate(m[0]).subject); } catch { /* skipped */ }
  }
  return out;
}

export const matchCertificateList: CertificateListHook = async (trx, tenantId, deviceId, certificates) => {
  if (!certificates.some((c) => c.isIdentity)) return;
  const rows = await trx('credential_issuances as i')
    .join('pki_connectors as c', function joinConnector() { this.on('c.id', '=', 'i.connector_id').andOn('c.tenant_id', '=', 'i.tenant_id'); })
    .join('credential_templates as t', function joinTemplate() { this.on('t.id', '=', 'i.template_id').andOn('t.tenant_id', '=', 'i.tenant_id'); })
    .where({ 'i.tenant_id': tenantId, 'i.device_id': deviceId, 'i.state': 'delivering' }).whereNot('c.kind', 'internal')
    .forUpdate('i').select('i.id', 'i.generation', 'i.state_at', 'c.ca_chain_pem', 't.subject') as
    Array<{ id: string; generation: number; state_at: Date; ca_chain_pem: string | null; subject: unknown }>;
  if (!rows.length) return;
  const render = await loadRenderContext(trx, tenantId, deviceId);
  if (!render) return;
  const taken = new Set<string>();
  for (const r of rows) {
    const subject = parseJson<unknown>(r.subject, null);
    if (!isCredentialSubject(subject)) continue;
    let rendered: CredentialSubject;
    try { rendered = renderSubject(subject, render.vars); } catch { continue; }
    const caSubjects = caSubjectsOf(r.ca_chain_pem);
    const hit = certificates.find((c) => !taken.has(c.sha256)
      && certificateMatches(c, { caSubjects, subject: rendered, sentAt: new Date(r.state_at) }));
    if (!hit) continue;
    taken.add(hit.sha256);
    const id = lower(r.id);
    const oneLine = (s: string): string => s.replace(/[\x00-\x1f\x7f]+/g, ', ').slice(0, 1024);
    await trx('credential_issuances').where({ tenant_id: tenantId, id }).update({
      state: 'issued', state_at: new Date(), cert_sha256: hit.sha256, serial_hex: hit.serialHex.replace(/[^0-9a-f]/g, '').slice(0, 128) || null,
      issuer: oneLine(hit.issuer), subject: oneLine(hit.subject), not_before: hit.notBefore, not_after: hit.notAfter,
      challenge_enc: null, challenge_expires_at: null, failure_code: null,
    });
    const generation = Number(r.generation);
    await audit.appendInTx(trx, {
      tenantId, action: generation > 1 ? 'pki.certificate_renewed' : 'pki.certificate_issued',
      target: { type: 'credential_issuance', id, device: deviceId },
      details: { generation, certSha256: hit.sha256, notAfter: hit.notAfter.toISOString(), source: 'certificate_list' },
    }, audit.system('integration', 'apple-edge'));
    emitChanged(trx, tenantId, [id], [deviceId]);
    await supersedeEarlier(trx, tenantId, id);
  }
};

// ── Preparation (the job pki.issuance-prepare) ───────────────────────────────────────────

export type PrepareOutcome = 'ready' | 'not_preparing' | 'deferred_rate' | 'deferred_presence' | 'failed';

interface Plan {
  deviceId: number;
  templateId: string;
  connector: ConnectorRow;
  artifactKey: string;
  artifactHash: string;
  enrollmentId: string | null;
  subject: CredentialSubject;
  san: Record<string, string>;
  eku: string[];
  keyUsage: number;
  keySize: number;
  validityDays: number;
  protocol: 'scep' | 'acme';
  keyType: 'RSA' | 'ECSECPrimeRandom';
  /** Delivered by DDM (lot P0-3, T9): the template's snapshot rendered for the device, the data of its asset. */
  asset: { snapshot: Record<string, JsonValue> } | null;
}

class PrepareFailure extends Error {
  constructor(readonly code: string, readonly unreachable = false) { super(code); this.name = 'PrepareFailure'; }
}

/** Fails one issuance being prepared, in its own transaction (device row first, then the issuance: the order of the
 *  writers of device_artifacts), with or without the follow-up (prepared again or the profile in error). */
async function failPreparation(tenantId: number, issuanceId: string, actor: DbActor, code: string, followUp: boolean,
  unreachable: { connectorId: string; label: string } | null): Promise<void> {
  await withTenantTransaction(tenantId, actor, async (trx) => {
    const r = await trx('credential_issuances').where({ tenant_id: tenantId, id: issuanceId })
      .first('device_id', 'template_id', 'connector_id', 'artifact_key', 'artifact_hash') as
      { device_id: number; template_id: string; connector_id: string; artifact_key: string; artifact_hash: string } | undefined;
    if (!r) return;
    await lockDeviceRows(trx, tenantId, [Number(r.device_id)]);
    const cur = await trx('credential_issuances').where({ tenant_id: tenantId, id: issuanceId }).forUpdate().first('state') as { state: string } | undefined;
    if (cur?.state !== 'preparing') return;
    await failIssuances(trx, tenantId, Number(r.device_id), [{ id: issuanceId, templateId: lower(r.template_id), connectorId: lower(r.connector_id) }],
      code, { artifactKey: r.artifact_key, artifactHash: String(r.artifact_hash).trim(), followUp });
    if (unreachable) {
      await raiseInTx(trx, tenantId, 'pki.connector_unreachable', { discriminant: unreachable.connectorId, params: { label: unreachable.label, code } })
        .catch((err: unknown) => logger.warn({ tenantId, err: { message: (err as Error)?.message } }, 'pki: alert not raised'));
    }
  });
}

/** The challenge of one preparation, from the connector (network; outside any transaction). null: none is asked. */
async function fetchChallenge(tenantId: number, issuanceId: string, p: Plan, actor: DbActor): Promise<{ value: string; expiresAt: Date | null; edgeId: string | null } | null> {
  const c = p.connector;
  try {
    // EST (T10): apple-edge, the registration authority, issues the challenge as for its own CA (SCEP only).
    if (c.kind === 'internal' || c.kind === 'est') {
      if (!c.edge_ca_ref) throw new PrepareFailure('connector_unavailable');
      if (!p.enrollmentId) throw new PrepareFailure('not_enrolled');
      const r = await internalCaPort().challenge(tenantId, c.edge_ca_ref, {
        issuanceRef: issuanceId, enrollmentId: p.enrollmentId, subject: p.subject, san: p.san, eku: p.eku, keyUsage: p.keyUsage,
        validityDays: p.validityDays, ttlSeconds: INTERNAL_CHALLENGE_TTL_SECONDS,
        // ACME (T8): the challenge is the ClientIdentifier; the minimum RSA size only means something for an RSA key.
        ...(p.keyType === 'RSA' ? { keySize: p.keySize } : {}),
        ...(p.protocol === 'acme' ? { kind: 'acme' as const } : {}),
      }, actor);
      return { value: r.challenge, expiresAt: r.expiresAt, edgeId: /^[0-9a-f-]{36}$/i.test(r.challengeId) ? r.challengeId.toLowerCase() : null };
    }
    if (c.kind === 'scep_external' && c.challenge_mode === 'ndes') {
      return { value: await ndesChallengeOf(c), expiresAt: new Date(Date.now() + NDES_CHALLENGE_TTL_MS), edgeId: null };
    }
    if (c.kind === 'scep_external' && c.challenge_mode === 'static') return { value: await staticChallengeOf(c), expiresAt: null, edgeId: null };
    if (c.kind === 'scep_external' && c.challenge_mode === 'none') return null;
    throw new PrepareFailure('connector_unavailable');
  } catch (err) {
    if (err instanceof PrepareFailure) throw err;
    if (isPkiCaError(err)) {
      if (err.retryable) throw new JobError(err.code, 'the internal CA did not answer');
      throw new PrepareFailure(preparationFailureCode(err.code));
    }
    if (err instanceof NdesError) {
      if (err.retryable) throw new JobError(err.code, 'the NDES server did not answer');
      throw new PrepareFailure(err.code, err.code === 'ndes_unreachable' || err.code === 'ndes_timeout');
    }
    if (err instanceof AppError) throw new PrepareFailure(preparationFailureCode(err.code));
    throw err;
  }
}

/**
 * Prepares one issuance (the body of the job; exported for the bench). A failure the job may retry (the CA or NDES did
 * not answer) is thrown as a JobError, unless `lastAttempt`: then the issuance fails (follow-up included).
 */
export async function prepareIssuance(tenantId: number, issuanceId: string, actor: DbActor, o: { lastAttempt?: boolean; now?: Date } = {}):
  Promise<PrepareOutcome> {
  const now = o.now ?? new Date();
  const id = lower(issuanceId);
  type Step = { kind: 'done'; outcome: PrepareOutcome } | { kind: 'fail'; code: string; followUp: boolean } | { kind: 'plan'; plan: Plan };
  const step: Step = await withTenantTransaction(tenantId, actor, async (trx): Promise<Step> => {
    const r = await trx('credential_issuances as i')
      .join('credential_templates as t', function joinTemplate() { this.on('t.id', '=', 'i.template_id').andOn('t.tenant_id', '=', 'i.tenant_id'); })
      .join('devices as d', function joinDevice() { this.on('d.id', '=', 'i.device_id').andOn('d.tenant_id', '=', 'i.tenant_id'); })
      .leftJoin('apple_devices as a', function joinApple() { this.on('a.device_id', '=', 'i.device_id').andOn('a.tenant_id', '=', 'i.tenant_id'); })
      .where({ 'i.tenant_id': tenantId, 'i.id': id }).forUpdate('i')
      .first('i.state', 'i.device_id', 'i.template_id', 'i.connector_id', 'i.artifact_key', 'i.artifact_hash', 'i.created_at',
        't.subject', 't.san', 't.eku', 't.key_usage', 't.key_size', 't.validity_days', 't.protocol', 't.key_type', 'd.last_checkin_at', 'a.enrollment_id') as Record<string, any> | undefined;
    if (!r || r.state !== 'preparing') return { kind: 'done', outcome: 'not_preparing' };
    const recent = await trx('credential_issuances').where({ tenant_id: tenantId }).where('prepared_at', '>', new Date(now.getTime() - 60_000))
      .first(trx.raw('count(*)::int AS n')) as { n: number } | undefined;
    if (Number(recent?.n ?? 0) >= PREPARATIONS_PER_MINUTE) return { kind: 'done', outcome: 'deferred_rate' };
    const connector = await connectorRow(trx, tenantId, lower(r.connector_id));
    if (needsPresence(connector) && !devicePresent(r.last_checkin_at ? new Date(r.last_checkin_at) : null, now)) {
      if (now.getTime() - new Date(r.created_at).getTime() > PRESENCE_GIVE_UP_MS) return { kind: 'fail', code: 'device_absent', followUp: false };
      return { kind: 'done', outcome: 'deferred_presence' };
    }
    if (connector.state !== 'active') return { kind: 'fail', code: 'connector_unavailable', followUp: true };
    const deviceId = Number(r.device_id);
    const render = await loadRenderContext(trx, tenantId, deviceId);
    if (!render) return { kind: 'fail', code: 'not_enrolled', followUp: false };
    const subject = parseJson<unknown>(r.subject, null);
    if (!isCredentialSubject(subject)) return { kind: 'fail', code: 'template_invalid', followUp: true };
    let renderedSubject: CredentialSubject;
    let renderedSan: CredentialSan;
    try {
      renderedSubject = renderSubject(subject, render.vars);
      renderedSan = renderSan(parseJson<CredentialSan>(r.san, {}) ?? {}, render.vars);
    } catch (err) {
      if (err instanceof RenderError) return { kind: 'fail', code: `render:${err.code}`.slice(0, 64), followUp: true };
      throw err;
    }
    const eku = Array.isArray(r.eku) ? r.eku.map(String) : String(r.eku ?? '').replace(/[{}]/g, '').split(',').filter(Boolean);
    // A declaration's credential (lot P0-3, T9): the data of its asset is built from the snapshot rendered for the device.
    let asset: Plan['asset'] = null;
    if (ddmIdentifierOf(r.artifact_key) !== null) {
      const facts = (await loadCredentialCompileFacts(trx, tenantId, [lower(r.template_id)])).get(lower(r.template_id));
      if (!facts) return { kind: 'fail', code: 'credential_unavailable', followUp: true };
      try {
        asset = { snapshot: renderVariables(facts.snapshot, render.vars) as Record<string, JsonValue> };
      } catch (err) {
        if (err instanceof RenderError) return { kind: 'fail', code: `render:${err.code}`.slice(0, 64), followUp: true };
        throw err;
      }
    }
    return {
      kind: 'plan', plan: {
        deviceId, templateId: lower(r.template_id), connector, artifactKey: r.artifact_key, artifactHash: String(r.artifact_hash).trim(),
        enrollmentId: r.enrollment_id ?? null, subject: renderedSubject, san: sanRecord(renderedSan), eku,
        keyUsage: Number(r.key_usage ?? 5), keySize: Number(r.key_size ?? 2048), validityDays: Number(r.validity_days ?? 365),
        protocol: r.protocol === 'acme' ? 'acme' : 'scep', keyType: r.key_type === 'ECSECPrimeRandom' ? 'ECSECPrimeRandom' : 'RSA', asset,
      },
    };
  });
  if (step.kind === 'done') return step.outcome;
  if (step.kind === 'fail') {
    await failPreparation(tenantId, id, actor, step.code, step.followUp, null);
    return 'failed';
  }
  const plan = step.plan;
  let challenge: Awaited<ReturnType<typeof fetchChallenge>>;
  try {
    challenge = await fetchChallenge(tenantId, id, plan, actor);
  } catch (err) {
    const transient = err instanceof JobError && err.retryable;
    if (transient && !o.lastAttempt) throw err;
    const code = err instanceof PrepareFailure ? err.code : err instanceof JobError ? preparationFailureCode(err.code) : null;
    if (code === null) throw err;
    const unreachable = transient || (err instanceof PrepareFailure && err.unreachable);
    await failPreparation(tenantId, id, actor, code, true, unreachable ? { connectorId: plan.connector.id, label: plan.connector.label } : null);
    return 'failed';
  }
  // The instance key derives the asset token: read before the transaction (it has its own, under an advisory lock).
  const at = new Date();
  const assetToken = plan.asset ? await assetTokenOf(tenantId, id, at) : null;
  return withTenantTransaction(tenantId, actor, async (trx): Promise<PrepareOutcome> => {
    const cur = await trx('credential_issuances').where({ tenant_id: tenantId, id }).forUpdate().first('state') as { state: string } | undefined;
    // Superseded meanwhile (a newer version of the profile): the challenge is dropped (never stored; it expires unused).
    if (cur?.state !== 'preparing') return 'not_preparing';
    const sealed = challenge ? await vault.seal(challengeLocator(tenantId, id), challenge.value, { trx, requestTenantId: tenantId }) : null;
    // Delivered by DDM (lot P0-3, T9): the size and hash of the data (the challenge in it) and the hash of the token of
    // its URL, never the data nor the token; the token lives as long as the challenge, 72 hours at most.
    let asset: Record<string, unknown> = {};
    let expiresAt = challenge?.expiresAt ?? null;
    if (plan.asset && assetToken) {
      const data = assetDataOf(plan.protocol, plan.asset.snapshot, challenge?.value ?? '');
      data.bytes.fill(0);
      const cap = new Date(at.getTime() + PKI_ASSET_DEFAULT_TTL_MS);
      expiresAt = expiresAt && expiresAt < cap ? expiresAt : cap;
      asset = { delivered_via: 'ddm', asset_token_hash: storedTokenHash(assetToken), asset_sha256: data.sha256, asset_size: data.size, asset_reads: 0 };
    }
    await trx('credential_issuances').where({ tenant_id: tenantId, id }).update({
      state: 'ready', state_at: at, prepared_at: at, challenge_enc: sealed, challenge_expires_at: expiresAt,
      edge_challenge_id: challenge?.edgeId ?? null, failure_code: null, attempts: trx.raw('attempts + 1'), ...asset,
    });
    await resolveInTx(trx, tenantId, 'pki.connector_unreachable', plan.connector.id)
      .catch((err: unknown) => logger.warn({ tenantId, err: { message: (err as Error)?.message } }, 'pki: alert not resolved'));
    await requestDeviceResolution(trx, tenantId, [plan.deviceId]);
    if (plan.asset) await requestDdmRecompute(trx, tenantId, { deviceIds: [plan.deviceId] });
    emitChanged(trx, tenantId, [id], [plan.deviceId]);
    return 'ready';
  });
}

async function runPrepare(ctx: JobContext<PreparePayloadT>): Promise<JobResult> {
  const tenantId = ctx.tenantId as number;
  const id = ctx.payload.issuanceId;
  const outcome = await prepareIssuance(tenantId, id, ctx.dbActor, { lastAttempt: ctx.isLastAttempt });
  if (outcome === 'deferred_rate') await sendPrepare(null, tenantId, id, RATE_DEFER_SECONDS);
  if (outcome === 'deferred_presence') await sendPrepare(null, tenantId, id, PRESENCE_DEFER_SECONDS);
  return { output: { outcome } };
}

let registered = false;

/** The issuance cycle: its job and its hooks into the delivery of the profiles (registerPkiModule). No I/O. */
export function registerPkiIssuance(): void {
  if (registered) return;
  registered = true;
  prepareJob = registerJob({
    name: PREPARE_QUEUE,
    scope: 'tenant',
    description: 'Prepare the certificate of a credential template for a device (challenge from its CA, sealed), then resolve the device',
    payload: PreparePayload,
    policy: 'standard',
    retry: { limit: 5, delaySeconds: 30, backoff: true, maxDelaySeconds: 1800 },
    timeoutSeconds: 120,
    notify: true,
    handler: runPrepare,
  });
  registerCredentialGate(credentialGate);
  registerCredentialDeliveryHooks({ beforeInstall, sent, final });
  registerCertificateListHook(matchCertificateList);
  registerStatusHook({ name: 'mdm.pki-assets', onDeclarationStatus: onPkiAssetStatus });
}
