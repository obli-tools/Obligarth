import { createHash } from 'node:crypto';
import { canonicalize, type JsonValue } from '../../apple/ddm/canonical';

// =============================================================================
// DDM credential assets (P0-3 §4.7, T9; P03-D10). Pure: no database, no logger (the unit tests load it alone).
//   - the identifier of the asset a configuration names in place of its reference to a credential.identity item:
//     obg.ast.pki-<12 hex> = SHA-256 of '<identifier of the configuration>|<template id>', so two configurations citing
//     one template each have their asset (and their issuance, keyed by the artifact);
//   - the declaration com.apple.asset.credential.scep or .acme the provider 'pki' serves: a Reference to the data
//     (DataURL MDM_PUBLIC_BASE/t/<key>/asset/<token>, ContentType application/json, Size, Hash-SHA-256), never the data
//     itself; Authentication None: the token of the URL authenticates (P03-D10, short term);
//   - the data: the dictionary of the SCEP or ACME payload rendered for the device (the template's snapshot), its
//     Challenge or ClientIdentifier put in, in canonical JSON. Built at the preparation (its size and hash go to the
//     issuance) and again at every read of the URL, from the sealed challenge: never kept in clear.
// KeyIsExtractable and AllowAllAppsAccess are keys of the configuration that uses the identity
// (com.apple.configuration.security.identity), not of the credential: left out of the data.
// =============================================================================

export const PKI_PROVIDER = 'pki';
export const PKI_ASSET_PREFIX = 'obg.ast.pki-';
/** The identifiers the provider 'pki' owns. */
export const PKI_ASSET_OWNS = /^obg\.ast\.pki-[0-9a-f]{12}$/;
export const PKI_ASSET_TYPES = { scep: 'com.apple.asset.credential.scep', acme: 'com.apple.asset.credential.acme' } as const;
/** The only asset types a provider may serve, and only the provider 'pki' (apple/ddm/validate.ts). */
export const PKI_ASSET_TYPE_SET: ReadonlySet<string> = new Set(Object.values(PKI_ASSET_TYPES));
export const PKI_ASSET_CONTENT_TYPE = 'application/json';
/** The TTL of an asset token when the challenge has none (static or no challenge): the internal CA's 72 hours. */
export const PKI_ASSET_DEFAULT_TTL_MS = 72 * 3600 * 1000;
/** The largest asset data (bounded by the CHECK of credential_issuances.asset_size). */
export const PKI_ASSET_MAX_BYTES = 1024 * 1024;

const CONFIG_ONLY_KEYS: ReadonlySet<string> = new Set(['KeyIsExtractable', 'AllowAllAppsAccess']);

/** The asset a configuration names for a template it cites. */
export function pkiAssetIdentifier(configIdentifier: string, templateId: string): string {
  const h = createHash('sha256').update(`${configIdentifier}|${String(templateId).toLowerCase()}`, 'utf8').digest('hex');
  return `${PKI_ASSET_PREFIX}${h.slice(0, 12)}`;
}

/** The identifier of the configuration of an artifact key ('ddm:<identifier>'); null for another channel. */
export function ddmIdentifierOf(artifactKey: string): string | null {
  return artifactKey.startsWith('ddm:') ? artifactKey.slice(4) : null;
}

/** A value of a snapshot in plain JSON: the typed values ($data, $int, $real, $date) as JSON can hold them. */
function plain(v: JsonValue, depth = 0): JsonValue {
  if (depth > 32) throw new Error('asset: too deep');
  if (Array.isArray(v)) return v.map((x) => plain(x, depth + 1));
  if (v && typeof v === 'object') {
    const keys = Object.keys(v);
    if (keys.length === 1) {
      const [k] = keys;
      const x = (v as Record<string, JsonValue>)[k];
      if (k === '$data' && typeof x === 'string') return x;
      if (k === '$int' && (typeof x === 'string' || typeof x === 'number')) return Number(x);
      if (k === '$real' && typeof x === 'number') return x;
      if (k === '$date' && typeof x === 'string') return x;
    }
    const out: Record<string, JsonValue> = {};
    for (const [k, x] of Object.entries(v)) out[k] = plain(x, depth + 1);
    return out;
  }
  return v;
}

export interface AssetData {
  bytes: Buffer;
  sha256: string;
  size: number;
}

/**
 * The data of a credential asset: the snapshot rendered for the device (variables already replaced), the secret put in
 * (Challenge for SCEP, ClientIdentifier for ACME; '' when the connector asks for none), in canonical JSON. Deterministic:
 * the same inputs give the same bytes, so the read of the URL matches the hash announced by the declaration.
 */
export function assetDataOf(protocol: 'scep' | 'acme', renderedSnapshot: Record<string, JsonValue>, secret: string): AssetData {
  const dict: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(renderedSnapshot)) if (!CONFIG_ONLY_KEYS.has(k)) dict[k] = plain(v);
  if (secret !== '') dict[protocol === 'acme' ? 'ClientIdentifier' : 'Challenge'] = secret;
  const bytes = Buffer.from(canonicalize(dict), 'utf8');
  if (bytes.length > PKI_ASSET_MAX_BYTES) throw new Error('asset: too large');
  return { bytes, sha256: createHash('sha256').update(bytes).digest('hex'), size: bytes.length };
}

/** The URL of the data of an asset (the token is 43 base64url characters). */
export function assetDataUrl(publicBase: string, tenantKey: string, token: string): string {
  return `${publicBase.replace(/\/+$/, '')}/t/${encodeURIComponent(tenantKey)}/asset/${token}`;
}

/** The last segment of the DataURL a stored declaration holds in place of the token: the issuance it is derived from.
 *  The token is put in only when the relay serves the declaration to apple-edge (expandAssetDataUrl), so it is never
 *  stored (apple_declarations, apple_declaration_sets). */
export const ASSET_TOKEN_PLACEHOLDER = 'obg-issuance-';
const PLACEHOLDER_RE = /\/asset\/obg-issuance-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;

/** The DataURL of a stored declaration: the issuance in place of the token. */
export function assetPlaceholderUrl(publicBase: string, tenantKey: string, issuanceId: string): string {
  return assetDataUrl(publicBase, tenantKey, `${ASSET_TOKEN_PLACEHOLDER}${String(issuanceId).toLowerCase()}`);
}

/** The issuance a stored DataURL names; null when it holds no placeholder. */
export function placeholderIssuanceOf(dataUrl: unknown): string | null {
  if (typeof dataUrl !== 'string') return null;
  const m = PLACEHOLDER_RE.exec(dataUrl);
  return m ? m[1] : null;
}

/** The DataURL served: its placeholder replaced by the token (43 base64url characters). */
export function expandAssetDataUrl(dataUrl: string, token: string): string {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('asset: token');
  return dataUrl.replace(PLACEHOLDER_RE, `/asset/${token}`);
}

export interface PkiAssetDeclaration {
  family: 'asset';
  identifier: string;
  type: string;
  payload: { [k: string]: JsonValue };
}

/** The declaration of a credential asset: a reference to its data, never the data. */
export function pkiAssetDeclaration(a: { identifier: string; protocol: 'scep' | 'acme'; dataUrl: string; sha256: string; size: number }): PkiAssetDeclaration {
  return {
    family: 'asset',
    identifier: a.identifier,
    type: PKI_ASSET_TYPES[a.protocol],
    payload: {
      Reference: { DataURL: a.dataUrl, ContentType: PKI_ASSET_CONTENT_TYPE, Size: a.size, 'Hash-SHA-256': a.sha256 },
      Authentication: { Type: 'None' },
    },
  };
}

