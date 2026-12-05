import { randomUUID, X509Certificate } from 'node:crypto';
import type { Knex } from 'knex';
import type { PkiChallengeMode, PkiConnectorKind, PkiConnectorState, PkiConnectorView } from '@obligarth/shared';
import { db } from '../../db';
import type { DbActor } from '../../db/context';
import { withTenantTransaction } from '../../db/tenantContext';
import { AppError } from '../../middleware/errorHandler';
import { vault } from '../../vault';
import { raiseInTx, resolveInTx } from '../../apple/alerts/service';
import { recordDeadline, retireDeadline } from '../../apple/integrations/deadlines';
import { internalCaPort, isPkiCaError, PkiCaError, type InternalCaFacts } from './caPort';
import { fetchNdesChallenge, isNdesError } from './ndes';
import { assertPkiUrl, PkiUrlError } from './network';
import { isEstError, normalizeEstUrl, probeEstServer } from './est';
import type { ConnectorCreateBody, ConnectorUpdateBody } from './schemas';

// =============================================================================
// The certificate authorities of a tenant (P0-3 §4.3): the connectors.
//   internal       created in 'provisioning' (committed first: its id is the CA's ca_ref at apple-edge), then the CA is
//                  created at apple-edge (idempotent on ca_ref) and the connector goes 'active' with the CA's chain,
//                  fingerprint and expiry (and its item of the échéancier, kind pki_ca); a failure leaves it in 'error'
//                  with last_error_code (a test provisions it again).
//   scep_external  an outside SCEP server: its URL checked (network.ts: assertPublicHttpUrl, private addresses refused
//                  unless PKI_ALLOWED_PRIVATE_CIDRS lists them); challenge none, static (the secret) or ndes (the
//                  administration page, its account and password): the secret sealed by the vault (secret_enc), never
//                  read back. A test of an NDES connector fetches one challenge and throws it away (never logged).
//   est            (T10) apple-edge is the registration authority of an outside EST server (RFC 7030): created in
//                  'provisioning' with its URL (the PKI rule, as scep_external) and the anchors of the client PKI
//                  (ca_chain_pem), then the "CA" is created at apple-edge (no key) and the RA identity (PKCS#12 and its
//                  password, given in the same request) is relayed to apple-edge, which seals the key. The brain never
//                  stores the RA identity: secret_enc stays NULL (CHECK pki_connectors_est_no_secret), the PKCS#12 lives
//                  only in the request. A connector left in 'error' needs the RA identity again (PATCH raPkcs12,
//                  raPassword): its test answers ra_identity_required. A test of an active one fetches …/cacerts.
//                  Its certificates are revoked by hand at the outside CA (revocation_manual), as scep_external.
// A connector whose secret was lost (the vault emptied secret_enc) goes to 'error' (secret_lost) at its next use.
// Retirement: refused (409 connector_in_use) while an active template names the connector; the internal CA is retired
// at apple-edge (every certificate revoked, final CRL). The rotation of the internal CA and the retirement of an active
// internal connector are guarded by the routes (approval 'pki'). Every call to apple-edge or to NDES is made outside
// any transaction. The audit entries are written by the routes and the approval executor (never a secret, never a PEM
// of key).
// =============================================================================

export interface ConnectorRow {
  id: string;
  tenant_id: number;
  kind: PkiConnectorKind;
  label: string;
  state: PkiConnectorState;
  state_at: Date;
  last_error_code: string | null;
  edge_ca_ref: string | null;
  ca_chain_pem: string | null;
  ca_sha256: string | null;
  ca_not_after: Date | null;
  scep_url: string | null;
  challenge_mode: PkiChallengeMode;
  ndes_admin_url: string | null;
  ndes_username: string | null;
  secret_enc: string | null;
  est_url: string | null;
  created_at: Date;
  updated_at: Date;
}

type Q = Knex | Knex.Transaction;

const COLS = ['id', 'tenant_id', 'kind', 'label', 'state', 'state_at', 'last_error_code', 'edge_ca_ref', 'ca_chain_pem', 'ca_sha256',
  'ca_not_after', 'scep_url', 'challenge_mode', 'ndes_admin_url', 'ndes_username', 'secret_enc', 'est_url', 'created_at', 'updated_at'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const iso = (d: Date | string | null): string | null => (d ? new Date(d).toISOString() : null);
const secretLocator = (tenantId: number, id: string) => ({ table: 'pki_connectors', column: 'secret_enc', pk: id, tenantId });

export const connectorNotFound = (): AppError => new AppError(404, 'Certificate authority not found', 'pkiConnectorNotFound');

/** A connector id of the URL (lower case), or 404. */
export function connectorId(raw: unknown): string {
  const s = String(raw ?? '').trim();
  if (!UUID_RE.test(s)) throw connectorNotFound();
  return s.toLowerCase();
}

export function connectorView(r: ConnectorRow, templateCount?: number): PkiConnectorView {
  return {
    id: r.id, kind: r.kind, label: r.label, state: r.state, stateAt: iso(r.state_at)!, lastErrorCode: r.last_error_code,
    challengeMode: r.challenge_mode, scepUrl: r.scep_url, ndesAdminUrl: r.ndes_admin_url, ndesUsername: r.ndes_username, estUrl: r.est_url,
    hasSecret: !!r.secret_enc, caSha256: r.ca_sha256, caNotAfter: iso(r.ca_not_after),
    ...(templateCount !== undefined ? { templateCount } : {}), createdAt: iso(r.created_at)!, updatedAt: iso(r.updated_at)!,
  };
}

export async function connectorRow(q: Q, tenantId: number, id: string, forUpdate = false): Promise<ConnectorRow> {
  let qb = q('pki_connectors').where({ tenant_id: tenantId, id }).first(COLS);
  if (forUpdate) qb = qb.forUpdate();
  const r = await qb as ConnectorRow | undefined;
  if (!r) throw connectorNotFound();
  return r;
}

/** The active templates that name a connector (id, label). */
export async function activeTemplatesOf(q: Q, tenantId: number, id: string): Promise<Array<{ id: string; label: string }>> {
  return q('credential_templates').where({ tenant_id: tenantId, connector_id: id, state: 'active' }).orderBy('label')
    .select('id', 'label') as Promise<Array<{ id: string; label: string }>>;
}

export async function listConnectors(tenantId: number, q: Q = db): Promise<PkiConnectorView[]> {
  const rows = await q('pki_connectors').where({ tenant_id: tenantId }).whereNot('state', 'retired').orderBy('label').select(COLS) as ConnectorRow[];
  const counts = await q('credential_templates').where({ tenant_id: tenantId, state: 'active' }).groupBy('connector_id')
    .select('connector_id').count({ n: '*' }) as Array<{ connector_id: string; n: string | number }>;
  const byId = new Map(counts.map((c) => [c.connector_id, Number(c.n)]));
  return rows.map((r) => connectorView(r, byId.get(r.id) ?? 0));
}

export async function getConnector(tenantId: number, id: string, q: Q = db): Promise<PkiConnectorView> {
  const r = await connectorRow(q, tenantId, id);
  return connectorView(r, (await activeTemplatesOf(q, tenantId, id)).length);
}

// ── Checks of the fields ──────────────────────────────────────────────────────────────────────────────────

const invalid = (field: string, code = 'pkiConnectorInvalid'): AppError =>
  new AppError(400, `Invalid certificate authority: ${field}`, code, { field });

/** A URL of an outside CA, checked by the PKI rule (P03-D6); 400 pkiUrlRefused otherwise. */
async function checkUrl(field: 'scepUrl' | 'ndesAdminUrl' | 'estUrl', url: string): Promise<void> {
  try {
    await assertPkiUrl(url, { https: field !== 'scepUrl' });
  } catch (err) {
    if (err instanceof PkiUrlError) {
      throw new AppError(400, 'This address of the certificate authority is refused', 'pkiUrlRefused', { field, reason: err.code });
    }
    throw err;
  }
}

interface ExternalFields {
  scepUrl: string;
  challengeMode: PkiChallengeMode;
  ndesAdminUrl: string | null;
  ndesUsername: string | null;
  /** undefined: kept as it is; null: removed; a string: sealed in place of the previous one. */
  secret: string | null | undefined;
  hasSecret: boolean;
}

/** The fields of an outside SCEP connector, consistent (pki_connectors_kind_fields). */
function checkExternal(f: ExternalFields): void {
  if (!f.scepUrl) throw invalid('scepUrl');
  if (f.challengeMode === 'ndes') {
    if (!f.ndesAdminUrl) throw invalid('ndesAdminUrl');
    if (!f.ndesUsername) throw invalid('ndesUsername');
    if (!(f.secret ?? (f.secret === undefined && f.hasSecret))) throw invalid('secret');
  } else {
    if (f.ndesAdminUrl || f.ndesUsername) throw invalid('ndesAdminUrl');
    if (f.challengeMode === 'static' && !(f.secret ?? (f.secret === undefined && f.hasSecret))) throw invalid('secret');
    if (f.challengeMode === 'none' && f.secret) throw invalid('secret');
  }
}

// ── EST ───────────────────────────────────────────────────────────────────────────────────────────────────

/** The anchors of the client PKI of an EST connector: 1 to 8 PEM CA certificates, re-encoded (nothing else kept). */
export function checkEstAnchors(pem: string | null | undefined): string {
  const blocks = String(pem ?? '').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];
  if (blocks.length < 1 || blocks.length > 8) throw invalid('anchorPem');
  const out: string[] = [];
  for (const b of blocks) {
    let c: X509Certificate;
    try { c = new X509Certificate(b); } catch { throw invalid('anchorPem'); }
    if (!c.ca) throw invalid('anchorPem');
    out.push(c.toString().trim());
  }
  const chain = `${out.join('\n')}\n`;
  if (chain.length > 65536) throw invalid('anchorPem');
  return chain;
}

export interface RaIdentityInput { pkcs12: Buffer; password: string }

/** The RA identity of a request (PKCS#12 base64 and its password), or null when absent; 400 when half given. */
export function raIdentityOf(body: { raPkcs12?: string | null; raPassword?: string | null }): RaIdentityInput | null {
  if (!body.raPkcs12 && body.raPassword == null) return null;
  if (!body.raPkcs12) throw invalid('raPkcs12');
  const pkcs12 = Buffer.from(body.raPkcs12.replace(/\s+/g, ''), 'base64');
  if (pkcs12.length === 0 || pkcs12.length > 65536) throw invalid('raPkcs12');
  return { pkcs12, password: body.raPassword ?? '' };
}

/** Pushes an EST connector to apple-edge: its "CA" (URL, anchors), then the RA identity when given (zeroed after).
 *  The facts returned expire at the earlier of the first anchor and the RA certificate. */
async function estFacts(tenantId: number, caRef: string, est: { estUrl: string; anchorPem: string }, ra: RaIdentityInput | null,
  actor: DbActor): Promise<InternalCaFacts & { created: boolean }> {
  try {
    let ca = await internalCaPort().createEst(tenantId, caRef, est, actor);
    if (ra) {
      const set = await internalCaPort().setRaIdentity(tenantId, caRef, ra, actor);
      if (set.raNotAfter.getTime() < ca.notAfter.getTime()) ca = { ...ca, notAfter: set.raNotAfter };
    }
    return ca;
  } finally {
    ra?.pkcs12.fill(0);
  }
}

// ── Internal CA ───────────────────────────────────────────────────────────────────────────────────────────

/** The code a failure of the internal CA leaves on the connector. */
function edgeCode(err: unknown): string {
  if (isPkiCaError(err)) return err.code;
  return 'edge_error';
}

/** Creates (or finds again) the CA of an internal connector at apple-edge and records it; on a failure the connector
 *  goes to 'error' with its code (and the alert pki.connector_unreachable when apple-edge did not answer). */
async function provisionInternal(tenantId: number, id: string, actor: DbActor, ra: RaIdentityInput | null = null): Promise<ConnectorRow> {
  const r = await connectorRow(db, tenantId, id);
  const caRef = r.edge_ca_ref ?? r.id;
  try {
    let ca: Awaited<ReturnType<ReturnType<typeof internalCaPort>['create']>>;
    if (r.kind === 'est') {
      // EST: the "CA" at apple-edge (URL and anchors), then the RA identity, relayed and forgotten. Without the RA
      // identity a connector that never had one cannot become active.
      if (!ra && r.state !== 'active' && r.state !== 'disabled') throw new PkiCaError('ra_identity_required', 'the RA identity is required', null, false);
      ca = await estFacts(tenantId, caRef, { estUrl: r.est_url ?? '', anchorPem: r.ca_chain_pem ?? '' }, ra, actor);
    } else {
      ca = await internalCaPort().create(tenantId, caRef, actor);
    }
    return await withTenantTransaction(tenantId, actor, async (trx) => {
      const cur = await connectorRow(trx, tenantId, id, true);
      if (cur.state === 'retired') return cur;
      const now = new Date();
      await trx('pki_connectors').where({ tenant_id: tenantId, id }).update({
        state: cur.state === 'disabled' ? 'disabled' : 'active', state_at: now, last_error_code: null, edge_ca_ref: caRef,
        ca_chain_pem: ca.chainPem, ca_sha256: ca.sha256.toLowerCase(), ca_not_after: ca.notAfter, updated_at: now,
      });
      await recordDeadline(trx, tenantId, { kind: 'pki_ca', subjectRef: id, label: cur.label, notAfter: ca.notAfter, source: 'brain' });
      await resolveInTx(trx, tenantId, 'pki.connector_unreachable', id);
      return connectorRow(trx, tenantId, id);
    });
  } catch (err) {
    if (!isPkiCaError(err)) throw err;
    const code = edgeCode(err);
    return withTenantTransaction(tenantId, actor, async (trx) => {
      const cur = await connectorRow(trx, tenantId, id, true);
      if (cur.state === 'retired' || cur.state === 'active') return cur;
      const now = new Date();
      await trx('pki_connectors').where({ tenant_id: tenantId, id }).update({ state: 'error', state_at: now, last_error_code: code, updated_at: now });
      if (err.retryable) {
        await raiseInTx(trx, tenantId, 'pki.connector_unreachable', { discriminant: id, params: { label: cur.label, code } });
      }
      return connectorRow(trx, tenantId, id);
    });
  }
}

// ── Creation, change ──────────────────────────────────────────────────────────────────────────────────────

/** Creates a connector (see above). Returns its view; an internal one may come back in 'error' (its CA not created). */
export async function createConnector(tenantId: number, body: ConnectorCreateBody, actor: DbActor & { userId?: number }):
  Promise<PkiConnectorView> {
  const id = randomUUID();
  const userId = actor.type === 'user' ? actor.userId : null;
  if (body.kind !== 'est' && (body.estUrl || body.anchorPem || body.raPkcs12 || body.raPassword != null)) throw invalid('kind');
  if (body.kind === 'est') {
    if (body.scepUrl || body.ndesAdminUrl || body.ndesUsername || body.secret || (body.challengeMode && body.challengeMode !== 'none')) {
      throw invalid('kind');
    }
    const estUrl = normalizeEstUrl(body.estUrl ?? '');
    if (!estUrl) throw invalid('estUrl');
    const anchors = checkEstAnchors(body.anchorPem);
    const ra = raIdentityOf(body);
    if (!ra) throw invalid('raPkcs12');
    await checkUrl('estUrl', estUrl);
    await withTenantTransaction(tenantId, actor, (trx) => trx('pki_connectors').insert({
      id, tenant_id: tenantId, kind: 'est', label: body.label, state: 'provisioning', edge_ca_ref: id, est_url: estUrl,
      ca_chain_pem: anchors, created_by: userId,
    }));
    return connectorView(await provisionInternal(tenantId, id, actor, ra), 0);
  }
  if (body.kind === 'internal') {
    if (body.scepUrl || body.ndesAdminUrl || body.ndesUsername || body.secret || (body.challengeMode && body.challengeMode !== 'none')) {
      throw invalid('kind');
    }
    await withTenantTransaction(tenantId, actor, (trx) => trx('pki_connectors').insert({
      id, tenant_id: tenantId, kind: 'internal', label: body.label, state: 'provisioning', edge_ca_ref: id, created_by: userId,
    }));
    return connectorView(await provisionInternal(tenantId, id, actor), 0);
  }
  const f: ExternalFields = {
    scepUrl: body.scepUrl ?? '', challengeMode: body.challengeMode ?? 'none', ndesAdminUrl: body.ndesAdminUrl ?? null,
    ndesUsername: body.ndesUsername ?? null, secret: body.secret ?? null, hasSecret: false,
  };
  checkExternal(f);
  await checkUrl('scepUrl', f.scepUrl);
  if (f.ndesAdminUrl) await checkUrl('ndesAdminUrl', f.ndesAdminUrl);
  await withTenantTransaction(tenantId, actor, async (trx) => {
    const sealed = f.secret ? await vault.seal(secretLocator(tenantId, id), f.secret, { trx, requestTenantId: tenantId }) : null;
    await trx('pki_connectors').insert({
      id, tenant_id: tenantId, kind: 'scep_external', label: body.label, state: 'active', scep_url: f.scepUrl,
      challenge_mode: f.challengeMode, ndes_admin_url: f.ndesAdminUrl, ndes_username: f.ndesUsername, secret_enc: sealed, created_by: userId,
    });
  });
  return getConnector(tenantId, id);
}

/** Changes a connector. Returns its view and the names of the fields changed (for the audit: never a value of secret). */
export async function updateConnector(tenantId: number, id: string, body: ConnectorUpdateBody, actor: DbActor):
  Promise<{ view: PkiConnectorView; changed: string[] }> {
  const r = await connectorRow(db, tenantId, id);
  if (r.state === 'retired') throw new AppError(409, 'This certificate authority is retired', 'pkiConnectorRetired');
  const changed: string[] = [];
  const set: Record<string, unknown> = {};
  if (body.label !== undefined && body.label !== r.label) { set.label = body.label; changed.push('label'); }
  if (body.state !== undefined && body.state !== r.state) {
    if (r.state === 'provisioning' || (r.state === 'error' && body.state === 'active')) {
      throw new AppError(409, 'Test the certificate authority to bring it back', 'pkiConnectorNotReady');
    }
    set.state = body.state;
    set.state_at = new Date();
    changed.push('state');
  }
  // EST (T10): a new URL, new anchors and/or a new RA identity are pushed to apple-edge after the change.
  let estPush: { ra: RaIdentityInput | null } | null = null;
  if (body.estUrl !== undefined || body.anchorPem !== undefined || body.raPkcs12 !== undefined || body.raPassword !== undefined) {
    if (r.kind !== 'est') throw invalid('kind');
    if (body.estUrl !== undefined) {
      const estUrl = normalizeEstUrl(body.estUrl ?? '');
      if (!estUrl) throw invalid('estUrl');
      if (estUrl !== r.est_url) { await checkUrl('estUrl', estUrl); set.est_url = estUrl; changed.push('estUrl'); }
    }
    if (body.anchorPem !== undefined) {
      const anchors = checkEstAnchors(body.anchorPem);
      if (anchors !== r.ca_chain_pem) { set.ca_chain_pem = anchors; changed.push('anchorPem'); }
    }
    const ra = raIdentityOf(body);
    if (ra) changed.push('raIdentity');
    if (ra || set.est_url !== undefined || set.ca_chain_pem !== undefined) estPush = { ra };
    // A working connector is pushed to apple-edge before anything is written: a refusal (a wrong PKCS#12 password, an
    // expired RA certificate…) leaves it as it was and answers the error. One that never worked is provisioned after.
    if (estPush && (r.state === 'active' || r.state === 'disabled')) {
      try {
        const ca = await estFacts(tenantId, r.edge_ca_ref ?? r.id,
          { estUrl: String(set.est_url ?? r.est_url ?? ''), anchorPem: String(set.ca_chain_pem ?? r.ca_chain_pem ?? '') }, estPush.ra, actor);
        Object.assign(set, { ca_chain_pem: ca.chainPem, ca_sha256: ca.sha256.toLowerCase(), ca_not_after: ca.notAfter, last_error_code: null });
      } catch (err) {
        throw toAppError(err);
      }
      estPush = null;
    }
  }
  const externalKeys = ['scepUrl', 'challengeMode', 'ndesAdminUrl', 'ndesUsername', 'secret'] as const;
  const touchesExternal = externalKeys.some((k) => body[k] !== undefined);
  let secret: string | null | undefined;
  if (touchesExternal) {
    if (r.kind !== 'scep_external') throw invalid('kind');
    const f: ExternalFields = {
      scepUrl: body.scepUrl ?? r.scep_url ?? '', challengeMode: body.challengeMode ?? r.challenge_mode,
      ndesAdminUrl: body.ndesAdminUrl !== undefined ? body.ndesAdminUrl : r.ndes_admin_url,
      ndesUsername: body.ndesUsername !== undefined ? body.ndesUsername : r.ndes_username,
      secret: body.secret, hasSecret: !!r.secret_enc,
    };
    // Back to no challenge: the secret goes away with it.
    if (f.challengeMode === 'none' && f.secret === undefined && r.secret_enc) f.secret = null;
    if (f.challengeMode !== 'ndes' && body.ndesAdminUrl === undefined && body.ndesUsername === undefined) {
      f.ndesAdminUrl = null;
      f.ndesUsername = null;
    }
    checkExternal(f);
    if (f.scepUrl !== r.scep_url) { await checkUrl('scepUrl', f.scepUrl); set.scep_url = f.scepUrl; changed.push('scepUrl'); }
    if (f.challengeMode !== r.challenge_mode) { set.challenge_mode = f.challengeMode; changed.push('challengeMode'); }
    if (f.ndesAdminUrl !== r.ndes_admin_url) {
      if (f.ndesAdminUrl) await checkUrl('ndesAdminUrl', f.ndesAdminUrl);
      set.ndes_admin_url = f.ndesAdminUrl;
      changed.push('ndesAdminUrl');
    }
    if (f.ndesUsername !== r.ndes_username) { set.ndes_username = f.ndesUsername; changed.push('ndesUsername'); }
    secret = f.secret;
    if (secret !== undefined) changed.push('secret');
  }
  if (changed.length > 0) {
    await withTenantTransaction(tenantId, actor, async (trx) => {
      const cur = await connectorRow(trx, tenantId, id, true);
      if (cur.state === 'retired') throw new AppError(409, 'This certificate authority is retired', 'pkiConnectorRetired');
      if (secret !== undefined) {
        set.secret_enc = secret ? await vault.seal(secretLocator(tenantId, id), secret, { trx, requestTenantId: tenantId }) : null;
        // A secret given again heals a connector that had lost it.
        if (secret && cur.state === 'error' && cur.last_error_code === 'secret_lost') {
          Object.assign(set, { state: 'active', state_at: new Date(), last_error_code: null });
        }
      }
      await trx('pki_connectors').where({ tenant_id: tenantId, id }).update({ ...set, updated_at: new Date() });
      const notAfter = set.ca_not_after ?? cur.ca_not_after;
      if ((set.label || set.ca_not_after) && (cur.kind === 'internal' || cur.kind === 'est') && notAfter) {
        await recordDeadline(trx, tenantId, { kind: 'pki_ca', subjectRef: id, label: String(set.label ?? cur.label), notAfter: new Date(notAfter as Date), source: 'brain' });
      }
    });
  }
  if (estPush) await provisionInternal(tenantId, id, actor, estPush.ra);
  return { view: await getConnector(tenantId, id), changed };
}

// ── Retirement, rotation ──────────────────────────────────────────────────────────────────────────────────

/** Refuses the retirement while an active template names the connector (409 connector_in_use, with the templates). */
export async function checkConnectorRetirable(q: Q, tenantId: number, id: string): Promise<ConnectorRow> {
  const r = await connectorRow(q, tenantId, id);
  if (r.state === 'retired') throw new AppError(409, 'This certificate authority is retired', 'pkiConnectorRetired');
  const templates = await activeTemplatesOf(q, tenantId, id);
  if (templates.length > 0) {
    throw new AppError(409, 'Active templates still use this certificate authority', 'connector_in_use', { templates: templates.slice(0, 50) });
  }
  return r;
}

/** Whether the retirement of this connector is guarded (approval 'pki'): an internal connector that holds a CA. */
export function retirementNeedsApproval(r: ConnectorRow): boolean {
  return r.kind === 'internal' && !!r.edge_ca_ref && !!r.ca_sha256;
}

/** Retires a connector: its internal CA retired at apple-edge (every certificate revoked, final CRL), then the row. */
export async function retireConnector(tenantId: number, id: string, actor: DbActor): Promise<{ revokedCertificates: number }> {
  const r = await checkConnectorRetirable(db, tenantId, id);
  let revoked = 0;
  if ((r.kind === 'internal' && r.edge_ca_ref && r.ca_sha256) || (r.kind === 'est' && r.edge_ca_ref)) {
    try {
      revoked = (await internalCaPort().retire(tenantId, r.edge_ca_ref, actor)).revoked;
    } catch (err) {
      // Already retired at apple-edge (a retry after a lost answer): the brain follows.
      if (!(isPkiCaError(err) && err.code === 'ca_not_found')) throw toAppError(err);
    }
  }
  await withTenantTransaction(tenantId, actor, async (trx) => {
    await checkConnectorRetirable(trx, tenantId, id);
    const now = new Date();
    await trx('pki_connectors').where({ tenant_id: tenantId, id })
      .update({ state: 'retired', state_at: now, secret_enc: null, last_error_code: null, updated_at: now });
    await retireDeadline(trx, tenantId, 'pki_ca', id);
    for (const kind of ['pki.connector_unreachable', 'pki.issuance_failures', 'pki.external_revocation_pending'] as const) {
      await resolveInTx(trx, tenantId, kind, id);
    }
  });
  return { revokedCertificates: revoked };
}

/** Checks that the connector is an active internal CA (the rotation). */
export async function checkRotatable(q: Q, tenantId: number, id: string): Promise<ConnectorRow> {
  const r = await connectorRow(q, tenantId, id);
  if (r.kind !== 'internal') throw new AppError(409, 'Only an internal certificate authority can be rotated', 'pkiConnectorNotInternal');
  if (r.state !== 'active' || !r.edge_ca_ref) throw new AppError(409, 'This certificate authority is not active', 'pkiConnectorNotReady');
  return r;
}

/** Rotates the internal CA: a new CA at apple-edge (the previous one keeps signing its CRL); the chain, fingerprint and
 *  expiry follow, and the item of the échéancier. */
export async function rotateInternalCa(tenantId: number, id: string, actor: DbActor): Promise<{ view: PkiConnectorView; previousSha256: string | null }> {
  const r = await checkRotatable(db, tenantId, id);
  let ca;
  try {
    ca = await internalCaPort().rotate(tenantId, r.edge_ca_ref!, actor);
  } catch (err) {
    throw toAppError(err);
  }
  await withTenantTransaction(tenantId, actor, async (trx) => {
    const cur = await connectorRow(trx, tenantId, id, true);
    const now = new Date();
    await trx('pki_connectors').where({ tenant_id: tenantId, id }).update({
      ca_chain_pem: ca.chainPem, ca_sha256: ca.sha256.toLowerCase(), ca_not_after: ca.notAfter, last_error_code: null, updated_at: now,
    });
    await recordDeadline(trx, tenantId, { kind: 'pki_ca', subjectRef: id, label: cur.label, notAfter: ca.notAfter, source: 'brain' });
  });
  return { view: await getConnector(tenantId, id), previousSha256: r.ca_sha256 };
}

// ── Test ──────────────────────────────────────────────────────────────────────────────────────────────────

export interface ConnectorTestResult {
  ok: boolean;
  /** The code of the failure ('ndes_unauthorized', 'secret_lost', 'unavailable'…), null when it succeeded. */
  code: string | null;
  view: PkiConnectorView;
}

/** Records the outcome of a test: a success clears the error and the alert; a failure keeps its code, puts a connector
 *  without its secret in 'error', and raises pki.connector_unreachable when the CA did not answer. */
async function recordTest(tenantId: number, id: string, actor: DbActor, code: string | null, unreachable: boolean, lost = false): Promise<void> {
  await withTenantTransaction(tenantId, actor, async (trx) => {
    const cur = await connectorRow(trx, tenantId, id, true);
    if (cur.state === 'retired') return;
    const now = new Date();
    if (code === null) {
      const back = cur.state === 'error' ? { state: 'active', state_at: now } : {};
      await trx('pki_connectors').where({ tenant_id: tenantId, id }).update({ ...back, last_error_code: null, updated_at: now });
      await resolveInTx(trx, tenantId, 'pki.connector_unreachable', id);
      return;
    }
    const toError = lost && cur.state !== 'disabled' ? { state: 'error', state_at: now } : {};
    await trx('pki_connectors').where({ tenant_id: tenantId, id }).update({ ...toError, last_error_code: code, updated_at: now });
    if (unreachable) await raiseInTx(trx, tenantId, 'pki.connector_unreachable', { discriminant: id, params: { label: cur.label, code } });
  });
}

/** Opens the secret of an outside connector; null when it was lost (the vault emptied it, or it cannot be opened). */
async function openSecret(r: ConnectorRow): Promise<string | null> {
  if (!r.secret_enc) return null;
  try {
    return await vault.openString(secretLocator(Number(r.tenant_id), r.id), r.secret_enc, { requestTenantId: Number(r.tenant_id) });
  } catch {
    return null;
  }
}

/** The static challenge of an outside connector for a preparation (T5): never logged, sealed again by the caller. */
export async function staticChallengeOf(r: ConnectorRow): Promise<string> {
  if (r.kind !== 'scep_external' || r.challenge_mode !== 'static') {
    throw new AppError(409, 'This certificate authority has no static challenge', 'pkiConnectorNotStatic');
  }
  const secret = await openSecret(r);
  if (secret === null) throw new AppError(409, 'The secret of this certificate authority was lost: enter it again', 'secret_lost');
  return secret;
}

/** Fetches one challenge of an NDES connector for a preparation (T5) or a test: never logged, never stored in clear. */
export async function ndesChallengeOf(r: ConnectorRow): Promise<string> {
  if (r.kind !== 'scep_external' || r.challenge_mode !== 'ndes' || !r.ndes_admin_url || !r.ndes_username) {
    throw new AppError(409, 'This certificate authority has no NDES page', 'pkiConnectorNotNdes');
  }
  const password = await openSecret(r);
  if (password === null) throw new AppError(409, 'The secret of this certificate authority was lost: enter it again', 'secret_lost');
  return fetchNdesChallenge({ adminUrl: r.ndes_admin_url, username: r.ndes_username, password });
}

/** Tests a connector (see recordTest). An internal one in 'provisioning' or 'error' is provisioned again; an active one
 *  answers its CRL. An NDES one fetches a challenge and throws it away. */
export async function testConnector(tenantId: number, id: string, actor: DbActor): Promise<ConnectorTestResult> {
  const r = await connectorRow(db, tenantId, id);
  if (r.state === 'retired') throw new AppError(409, 'This certificate authority is retired', 'pkiConnectorRetired');
  if (r.kind === 'internal') {
    if (r.state === 'provisioning' || r.state === 'error' || !r.ca_sha256) {
      const after = await provisionInternal(tenantId, id, actor);
      return { ok: after.state === 'active' || after.state === 'disabled', code: after.last_error_code, view: await getConnector(tenantId, id) };
    }
    try {
      await internalCaPort().crl(tenantId, r.edge_ca_ref!, actor);
      await recordTest(tenantId, id, actor, null, false);
      return { ok: true, code: null, view: await getConnector(tenantId, id) };
    } catch (err) {
      if (!isPkiCaError(err)) throw err;
      await recordTest(tenantId, id, actor, err.code, err.retryable);
      return { ok: false, code: err.code, view: await getConnector(tenantId, id) };
    }
  }
  if (r.kind === 'est') return testEst(tenantId, r, actor);
  // An outside SCEP server: its address again (the allow-list may have changed), then its challenge.
  if (r.challenge_mode !== 'none' && (await openSecret(r)) === null) {
    await recordTest(tenantId, id, actor, 'secret_lost', false, true);
    return { ok: false, code: 'secret_lost', view: await getConnector(tenantId, id) };
  }
  try {
    await assertPkiUrl(r.scep_url ?? '');
  } catch (err) {
    if (!(err instanceof PkiUrlError)) throw err;
    const code = err.code === 'url_unresolved' ? 'scep_unreachable' : 'scep_url_refused';
    await recordTest(tenantId, id, actor, code, err.code === 'url_unresolved');
    return { ok: false, code, view: await getConnector(tenantId, id) };
  }
  if (r.challenge_mode === 'ndes') {
    try {
      // The challenge is thrown away at once: a test proves the account, the page and the network, nothing else.
      const challenge = await ndesChallengeOf(r);
      void challenge;
    } catch (err) {
      if (isNdesError(err)) {
        await recordTest(tenantId, id, actor, err.code, err.retryable || err.code === 'ndes_tls');
        return { ok: false, code: err.code, view: await getConnector(tenantId, id) };
      }
      if (err instanceof AppError && err.code === 'secret_lost') {
        await recordTest(tenantId, id, actor, 'secret_lost', false, true);
        return { ok: false, code: 'secret_lost', view: await getConnector(tenantId, id) };
      }
      throw err;
    }
  }
  await recordTest(tenantId, id, actor, null, false);
  return { ok: true, code: null, view: await getConnector(tenantId, id) };
}

/** Tests an EST connector: one that never reached 'active' needs its RA identity again (ra_identity_required); an
 *  active one has its address screened again and its server probed (GET …/cacerts, see est.ts). */
async function testEst(tenantId: number, r: ConnectorRow, actor: DbActor): Promise<ConnectorTestResult> {
  if (r.state === 'provisioning' || r.state === 'error' || !r.ca_sha256) {
    const after = await provisionInternal(tenantId, r.id, actor, null);
    return { ok: after.state === 'active' || after.state === 'disabled', code: after.last_error_code, view: await getConnector(tenantId, r.id) };
  }
  try {
    await probeEstServer({ estUrl: r.est_url ?? '', anchorPem: r.ca_chain_pem });
  } catch (err) {
    if (!isEstError(err)) throw err;
    await recordTest(tenantId, r.id, actor, err.code, err.retryable);
    return { ok: false, code: err.code, view: await getConnector(tenantId, r.id) };
  }
  await recordTest(tenantId, r.id, actor, null, false);
  return { ok: true, code: null, view: await getConnector(tenantId, r.id) };
}

// ── Downloads ─────────────────────────────────────────────────────────────────────────────────────────────

/** The chain of the CA of a connector (PEM), for the RADIUS servers and the anchors; 404 while there is none. */
export async function connectorCaPem(tenantId: number, id: string): Promise<{ label: string; pem: string }> {
  const r = await connectorRow(db, tenantId, id);
  if (!r.ca_chain_pem) throw new AppError(404, 'This certificate authority has no certificate here', 'pkiCaNotAvailable');
  return { label: r.label, pem: r.ca_chain_pem };
}

/** The CRL (DER) of an internal CA; 404 for an outside CA (published by its own server). */
export async function connectorCrl(tenantId: number, id: string, actor: DbActor): Promise<{ label: string; der: Buffer }> {
  const r = await connectorRow(db, tenantId, id);
  if (r.kind !== 'internal' || !r.edge_ca_ref || !r.ca_sha256) {
    throw new AppError(404, 'The revocation list of this certificate authority is published by its own server', 'pkiCrlNotAvailable');
  }
  try {
    return { label: r.label, der: await internalCaPort().crl(tenantId, r.edge_ca_ref, actor) };
  } catch (err) {
    throw toAppError(err);
  }
}

/** A failure of the internal CA for the console: 503 when apple-edge is unavailable, 409 otherwise. */
export function toAppError(err: unknown): unknown {
  if (!isPkiCaError(err)) return err;
  if (err.code === 'ca_not_found') return new AppError(409, 'The certificate authority is unknown to the device service', 'pkiCaNotFound');
  if (err.retryable || err.code === 'disabled' || err.code === 'unavailable') {
    return new AppError(503, 'The device service is unavailable', 'pkiEdgeUnavailable', { reason: err.code });
  }
  return new AppError(409, 'The device service refused the operation', 'pkiEdgeRefused', { reason: err.code });
}
