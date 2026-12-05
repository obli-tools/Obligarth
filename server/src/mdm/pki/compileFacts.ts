import type { Knex } from 'knex';
import { CREDENTIAL_ITEM_TYPE, type CredentialProtocol, type JsonValue } from '@obligarth/shared';
import type { CredentialTemplateCompileFacts } from '../apple/compile';
import type { CredentialTemplateFact } from '../policies/validate';
import { SnapshotError, buildAcmeSnapshot, buildScepSnapshot, type ConnectorFacts, type SnapshotTemplate } from './model';

// =============================================================================
// What the policies read of the credential templates (lot P0-3, T4): the
// validation, whether a credential.identity item names an active template of
// the tenant serving Apple; the compilation, the snapshot of each template
// (never a secret: buildScepSnapshot / buildAcmeSnapshot) and its anchors (the
// CA of its connector when include_ca_anchor, its extra anchor), as base64 DER.
// The SCEP address of an internal connector is apple-edge's device surface:
// MDM_PUBLIC_BASE/t/<tenant key>/pki/<edge CA ref>/scep.
// =============================================================================

type Q = Knex | Knex.Transaction;

const PEM_CERT_RE = /-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+?)-----END CERTIFICATE-----/g;

/** The certificates of a PEM text, each as base64 DER (whitespace removed), in order. */
export function pemCertificates(pem: string | null | undefined): string[] {
  if (!pem) return [];
  const out: string[] = [];
  for (const m of pem.matchAll(PEM_CERT_RE)) {
    const b64 = m[1].replace(/\s+/g, '');
    if (b64 && b64.length % 4 === 0) out.push(b64);
  }
  return out;
}

/** Does a policy content (as sent: not validated yet) hold a credential.identity item? */
function citesCredential(content: unknown): boolean {
  const items = (content as { sections?: { apple?: { items?: unknown } } } | null)?.sections?.apple?.items;
  return Array.isArray(items) && items.some((i) => !!i && typeof i === 'object' && (i as { type?: unknown }).type === CREDENTIAL_ITEM_TYPE);
}

/** The templates of the tenant as the validation reads them; an empty map (no query) when the content cites none. */
export async function credentialTemplateFactsFor(q: Q, tenantId: number, content: unknown): Promise<Map<string, CredentialTemplateFact>> {
  const out = new Map<string, CredentialTemplateFact>();
  if (!citesCredential(content)) return out;
  const rows = await q('credential_templates').where({ tenant_id: tenantId }).select('id', 'state', 'platforms') as
    Array<{ id: string; state: string; platforms: string[] | null }>;
  for (const r of rows) out.set(String(r.id).toLowerCase(), { state: r.state, platforms: r.platforms ?? [] });
  return out;
}

interface CompileRow {
  id: string;
  protocol: CredentialProtocol;
  subject: unknown;
  san: unknown;
  key_type: SnapshotTemplate['keyType'];
  key_size: number;
  key_usage: number;
  eku: string[] | null;
  hardware_bound: boolean;
  attest: boolean;
  key_extractable: boolean;
  allow_all_apps_access: boolean;
  include_ca_anchor: boolean;
  extra_anchor_pem: string | null;
  c_kind: ConnectorFacts['kind'];
  c_label: string;
  c_state: string;
  c_scep_url: string | null;
  c_ca_sha256: string | null;
  c_ca_chain_pem: string | null;
  c_edge_ca_ref: string | null;
}

const parseJson = (v: unknown): unknown => {
  if (typeof v !== 'string') return v;
  try { return JSON.parse(v); } catch { return null; }
};

/** The compilation facts of one template row; null when no snapshot can be built (no address for its connector). */
export function compileFactsOf(r: CompileRow, edge: { base: string | null; tenantKey: string | null }): CredentialTemplateCompileFacts | null {
  const template: SnapshotTemplate = {
    id: r.id, protocol: r.protocol,
    subject: (parseJson(r.subject) ?? []) as SnapshotTemplate['subject'], san: (parseJson(r.san) ?? {}) as SnapshotTemplate['san'],
    keyType: r.key_type, keySize: Number(r.key_size), keyUsage: Number(r.key_usage), eku: r.eku ?? [],
    hardwareBound: r.hardware_bound, attest: r.attest, keyExtractable: r.key_extractable, allowAllAppsAccess: r.allow_all_apps_access,
  };
  const connector: ConnectorFacts = {
    kind: r.c_kind, label: r.c_label, state: r.c_state, scepUrl: r.c_scep_url, caSha256: r.c_ca_sha256 ? r.c_ca_sha256.trim() : null,
  };
  // apple-edge serves SCEP at /t/<key>/pki/<ref>/scep and ACME at /t/<key>/acme/<ref>/directory (T8).
  const tenantBase = edge.base && edge.tenantKey && r.c_edge_ca_ref ? `${edge.base}/t/${edge.tenantKey}` : null;
  let snapshot: Record<string, JsonValue>;
  try {
    snapshot = r.protocol === 'acme'
      ? buildAcmeSnapshot(template, connector, { acmeDirectoryUrl: tenantBase ? `${tenantBase}/acme/${r.c_edge_ca_ref}/directory` : null })
      : buildScepSnapshot(template, connector, { scepUrl: tenantBase ? `${tenantBase}/pki/${r.c_edge_ca_ref}/scep` : null });
  } catch (err) {
    if (err instanceof SnapshotError) return null;
    throw err;
  }
  const anchors = [...(r.include_ca_anchor ? pemCertificates(r.c_ca_chain_pem) : []), ...pemCertificates(r.extra_anchor_pem)];
  return { protocol: r.protocol, snapshot, anchors: [...new Set(anchors)] };
}

/** The template ids the settings of the devices cite (a credential.identity setting, or a companion of one). */
export function citedTemplateIds(settings: Iterable<{ type: string; value?: JsonValue; companions?: Array<{ type: string; values: Record<string, JsonValue> }> }>): string[] {
  const ids = new Set<string>();
  const add = (v: unknown): void => {
    const id = v && typeof v === 'object' ? (v as Record<string, unknown>).templateId : undefined;
    if (typeof id === 'string' && /^[0-9a-f-]{36}$/i.test(id)) ids.add(id.toLowerCase());
  };
  for (const s of settings) {
    if (s.type === CREDENTIAL_ITEM_TYPE) add(s.value);
    for (const c of s.companions ?? []) if (c.type === CREDENTIAL_ITEM_TYPE) add(c.values);
  }
  return [...ids].sort();
}

/** The compilation facts of the active templates cited (id lower case), with their connector not retired. */
export async function loadCredentialCompileFacts(q: Q, tenantId: number, ids: string[]): Promise<Map<string, CredentialTemplateCompileFacts>> {
  const out = new Map<string, CredentialTemplateCompileFacts>();
  if (ids.length === 0) return out;
  const rows = await q('credential_templates as t')
    .join('pki_connectors as c', function joinConnector() { this.on('c.tenant_id', 't.tenant_id').andOn('c.id', 't.connector_id'); })
    .where('t.tenant_id', tenantId).where('t.state', 'active').whereNot('c.state', 'retired')
    .whereRaw('t.id = ANY (?::uuid[])', [ids])
    .select('t.id', 't.protocol', 't.subject', 't.san', 't.key_type', 't.key_size', 't.key_usage', 't.eku', 't.hardware_bound', 't.attest',
      't.key_extractable', 't.allow_all_apps_access', 't.include_ca_anchor', 't.extra_anchor_pem',
      'c.kind as c_kind', 'c.label as c_label', 'c.state as c_state', 'c.scep_url as c_scep_url', 'c.ca_sha256 as c_ca_sha256',
      'c.ca_chain_pem as c_ca_chain_pem', 'c.edge_ca_ref as c_edge_ca_ref') as CompileRow[];
  if (rows.length === 0) return out;
  const tenant = await q('tenants').where({ id: tenantId }).first('mdm_key') as { mdm_key: string | null } | undefined;
  // Loaded here, not at the top: the pure helpers of this module are loaded by the unit tests, without the environment.
  const { config } = await import('../../config');
  const edge = { base: config.apple.mdmPublicBase ?? null, tenantKey: tenant?.mdm_key ?? null };
  for (const r of rows) {
    const facts = compileFactsOf(r, edge);
    if (facts) out.set(String(r.id).toLowerCase(), facts);
  }
  return out;
}
