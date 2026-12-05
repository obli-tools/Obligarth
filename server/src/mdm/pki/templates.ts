import type { Knex } from 'knex';
import {
  CREDENTIAL_DEFAULT_EKU, CREDENTIAL_ITEM_TYPE, type CredentialKeyType, type CredentialPlatform, type CredentialProtocol, type CredentialSan,
  type CredentialSubject, type CredentialTemplateState, type CredentialTemplateView,
} from '@obligarth/shared';
import { db } from '../../db';
import type { DbActor } from '../../db/context';
import { withTenantTransaction } from '../../db/tenantContext';
import { AppError } from '../../middleware/errorHandler';
import { validateTemplate, type ConnectorFacts, type TemplateDraft, type TemplateIssue } from './model';
import type { TemplateCreateBody, TemplateUpdateBody } from './schemas';

// =============================================================================
// The templates of the device certificates (P0-3 §4.3). Creation and change are checked by validateTemplate (model.ts)
// against their connector; Android is refused ('platform_not_supported', P0-9); ACME (T8) is served
// by the internal connector only ('acme_requires_internal'). A change bumps updated_at: the compilation (T4) builds a new snapshot from it, hence a new hash
// of the artifacts, a reinstallation and a new issuance. Retirement is refused (409 template_in_use, with the list) while
// a published version of a policy holds a credential.identity item that names the template.
// =============================================================================

type Q = Knex | Knex.Transaction;

interface TemplateRow {
  id: string;
  tenant_id: number;
  connector_id: string;
  label: string;
  protocol: CredentialProtocol;
  platforms: CredentialPlatform[];
  subject: CredentialSubject;
  san: CredentialSan;
  key_type: CredentialKeyType;
  key_size: number;
  key_usage: number;
  eku: string[];
  validity_days: number;
  renew_before_days: number;
  hardware_bound: boolean;
  attest: boolean;
  key_extractable: boolean;
  allow_all_apps_access: boolean;
  include_ca_anchor: boolean;
  extra_anchor_pem: string | null;
  state: CredentialTemplateState;
  created_at: Date;
  updated_at: Date;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const iso = (d: Date | string): string => new Date(d).toISOString();

export const templateNotFound = (): AppError => new AppError(404, 'Certificate template not found', 'pkiTemplateNotFound');

export function templateId(raw: unknown): string {
  const s = String(raw ?? '').trim();
  if (!UUID_RE.test(s)) throw templateNotFound();
  return s.toLowerCase();
}

export function templateView(r: TemplateRow, connectorLabel?: string): CredentialTemplateView {
  return {
    id: r.id, connectorId: r.connector_id, ...(connectorLabel !== undefined ? { connectorLabel } : {}), label: r.label, protocol: r.protocol,
    platforms: r.platforms, subject: r.subject, san: r.san ?? {}, keyType: r.key_type, keySize: r.key_size, keyUsage: r.key_usage,
    eku: r.eku, validityDays: r.validity_days, renewBeforeDays: r.renew_before_days, hardwareBound: r.hardware_bound, attest: r.attest,
    keyExtractable: r.key_extractable, allowAllAppsAccess: r.allow_all_apps_access, includeCaAnchor: r.include_ca_anchor,
    hasExtraAnchor: !!r.extra_anchor_pem, state: r.state, createdAt: iso(r.created_at), updatedAt: iso(r.updated_at),
  };
}

async function templateRow(q: Q, tenantId: number, id: string, forUpdate = false): Promise<TemplateRow> {
  let qb = q('credential_templates').where({ tenant_id: tenantId, id }).first('*');
  if (forUpdate) qb = qb.forUpdate();
  const r = await qb as TemplateRow | undefined;
  if (!r) throw templateNotFound();
  return r;
}

export async function listTemplates(tenantId: number, q: Q = db): Promise<CredentialTemplateView[]> {
  const rows = await q('credential_templates as t').join('pki_connectors as c', function on() {
    this.on('c.tenant_id', '=', 't.tenant_id').andOn('c.id', '=', 't.connector_id');
  }).where('t.tenant_id', tenantId).where('t.state', 'active').orderBy('t.label').select('t.*', 'c.label as connector_label') as
    Array<TemplateRow & { connector_label: string }>;
  return rows.map((r) => templateView(r, r.connector_label));
}

export async function getTemplate(tenantId: number, id: string, q: Q = db): Promise<CredentialTemplateView> {
  const r = await templateRow(q, tenantId, id);
  const c = await q('pki_connectors').where({ tenant_id: tenantId, id: r.connector_id }).first('label') as { label: string } | undefined;
  return templateView(r, c?.label);
}

/** The facts of the connector a template names (locked for share: no retirement meanwhile), or null. */
async function connectorFacts(trx: Knex.Transaction, tenantId: number, connectorId: string): Promise<ConnectorFacts | null> {
  const c = await trx('pki_connectors').where({ tenant_id: tenantId, id: connectorId }).forShare()
    .first('kind', 'label', 'state', 'scep_url', 'ca_sha256') as
    { kind: ConnectorFacts['kind']; label: string; state: string; scep_url: string | null; ca_sha256: string | null } | undefined;
  return c ? { kind: c.kind, label: c.label, state: c.state, scepUrl: c.scep_url, caSha256: c.ca_sha256 } : null;
}

/** 400 with the issues of a template; the refusals of a platform or a protocol keep their own code. */
function refuseIssues(issues: TemplateIssue[]): never {
  const code = issues.some((i) => i.code === 'platform_not_supported') ? 'platform_not_supported'
    : issues.some((i) => i.code === 'connector_unavailable') ? 'pkiConnectorUnavailable' : 'pkiTemplateInvalid';
  throw new AppError(400, 'Invalid certificate template', code, { issues: issues.slice(0, 50) });
}


type Fields = Omit<TemplateDraft, 'subject' | 'san'> & {
  subject: CredentialSubject; san: CredentialSan; keyExtractable: boolean; allowAllAppsAccess: boolean; includeCaAnchor: boolean;
};

const rowOf = (f: Fields): Record<string, unknown> => ({
  label: f.label, protocol: f.protocol, platforms: f.platforms, subject: JSON.stringify(f.subject), san: JSON.stringify(f.san),
  key_type: f.keyType, key_size: f.keySize, key_usage: f.keyUsage, eku: f.eku, validity_days: f.validityDays,
  renew_before_days: f.renewBeforeDays, hardware_bound: f.hardwareBound, attest: f.attest, key_extractable: f.keyExtractable,
  allow_all_apps_access: f.allowAllAppsAccess, include_ca_anchor: f.includeCaAnchor, extra_anchor_pem: f.extraAnchorPem,
});

export async function createTemplate(tenantId: number, body: TemplateCreateBody, actor: DbActor): Promise<CredentialTemplateView> {
  // ACME (T8, decision P03-D11): a hardware-bound key with attestation by default, EC P-256 unless told otherwise.
  const acme = body.protocol === 'acme';
  const keyType = body.keyType ?? (acme ? 'ECSECPrimeRandom' : 'RSA');
  const f: Fields = {
    label: body.label, protocol: body.protocol, platforms: body.platforms ?? ['apple'], subject: body.subject as CredentialSubject,
    san: (body.san ?? {}) as CredentialSan, keyType, keySize: body.keySize ?? (keyType === 'ECSECPrimeRandom' ? 256 : 2048), keyUsage: body.keyUsage ?? 5,
    eku: body.eku ?? [CREDENTIAL_DEFAULT_EKU], validityDays: body.validityDays ?? 365, renewBeforeDays: body.renewBeforeDays ?? 30,
    hardwareBound: body.hardwareBound ?? acme, attest: body.attest ?? (acme && (body.hardwareBound ?? true)), keyExtractable: body.keyExtractable ?? false,
    allowAllAppsAccess: body.allowAllAppsAccess ?? false, includeCaAnchor: body.includeCaAnchor ?? true, extraAnchorPem: body.extraAnchorPem ?? null,
  };
  const connectorId = body.connectorId.toLowerCase();
  const userId = actor.type === 'user' ? actor.userId : null;
  const id = await withTenantTransaction(tenantId, actor, async (trx) => {
    const issues = validateTemplate(f, await connectorFacts(trx, tenantId, connectorId));
    if (issues.length) refuseIssues(issues);
    const [row] = await trx('credential_templates').insert({ tenant_id: tenantId, connector_id: connectorId, ...rowOf(f), created_by: userId })
      .returning('id') as Array<{ id: string }>;
    return row.id;
  });
  return getTemplate(tenantId, id);
}

/** Changes a template. Returns its view and the names of the fields changed (the audit). */
export async function updateTemplate(tenantId: number, id: string, body: TemplateUpdateBody, actor: DbActor):
  Promise<{ view: CredentialTemplateView; changed: string[] }> {
  const changed = await withTenantTransaction(tenantId, actor, async (trx) => {
    const r = await templateRow(trx, tenantId, id, true);
    if (r.state === 'retired') throw new AppError(409, 'This certificate template is retired', 'pkiTemplateRetired');
    const before: Fields = {
      label: r.label, protocol: r.protocol, platforms: r.platforms, subject: r.subject, san: r.san ?? {}, keyType: r.key_type,
      keySize: r.key_size, keyUsage: r.key_usage, eku: r.eku, validityDays: r.validity_days, renewBeforeDays: r.renew_before_days,
      hardwareBound: r.hardware_bound, attest: r.attest, keyExtractable: r.key_extractable, allowAllAppsAccess: r.allow_all_apps_access,
      includeCaAnchor: r.include_ca_anchor, extraAnchorPem: r.extra_anchor_pem,
    };
    const after: Fields = { ...before };
    for (const [k, v] of Object.entries(body)) if (v !== undefined) (after as unknown as Record<string, unknown>)[k] = v;
    const names = (Object.keys(after) as Array<keyof Fields>).filter((k) => JSON.stringify(after[k]) !== JSON.stringify(before[k]));
    if (names.length === 0) return [];
    const issues = validateTemplate(after, await connectorFacts(trx, tenantId, r.connector_id));
    if (issues.length) refuseIssues(issues);
    await trx('credential_templates').where({ tenant_id: tenantId, id }).update({ ...rowOf(after), updated_at: new Date() });
    // Field names only: never the PEM of an anchor in the audit.
    return names.map(String);
  });
  return { view: await getTemplate(tenantId, id), changed };
}

/** The policies whose published version holds a credential.identity item naming the template. */
export async function policiesCitingTemplate(q: Q, tenantId: number, id: string): Promise<Array<{ id: string; name: string }>> {
  const probe = JSON.stringify({ sections: { apple: { items: [{ type: CREDENTIAL_ITEM_TYPE, values: { templateId: id } }] } } });
  const rows = await q('policy_versions as v').join('policies as p', function on() {
    this.on('p.tenant_id', '=', 'v.tenant_id').andOn('p.id', '=', 'v.policy_id');
  }).where('v.tenant_id', tenantId).where('v.state', 'published').whereNot('p.state', 'archived')
    .whereRaw('v.content @> ?::jsonb', [probe]).distinct('p.uuid', 'p.name').orderBy('p.name').limit(51) as Array<{ uuid: string; name: string }>;
  return rows.map((r) => ({ id: String(r.uuid), name: r.name }));
}

export async function retireTemplate(tenantId: number, id: string, actor: DbActor): Promise<{ label: string }> {
  return withTenantTransaction(tenantId, actor, async (trx) => {
    const r = await templateRow(trx, tenantId, id, true);
    if (r.state === 'retired') throw new AppError(409, 'This certificate template is retired', 'pkiTemplateRetired');
    const policies = await policiesCitingTemplate(trx, tenantId, id);
    if (policies.length > 0) {
      throw new AppError(409, 'Published policies still use this certificate template', 'template_in_use', { policies: policies.slice(0, 50) });
    }
    await trx('credential_templates').where({ tenant_id: tenantId, id }).update({ state: 'retired', updated_at: new Date() });
    return { label: r.label };
  });
}
