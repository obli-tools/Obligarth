import {
  APP_MANAGED_DECLARATION, APPLE_APP_OPTION_DEFAULTS, CREDENTIAL_ITEM_TYPE, RAW_PROFILE_TYPE, isPayloadRef, SETTING_TYPE_PREFIX, identifierFits, isSecretRef, variablesOf,
  type ArtifactChannel, type JsonValue,
} from '@obligarth/shared';
import { canonicalize, sha256Hex } from '../../apple/ddm/canonical';
import { payloadRefsOf, type PayloadCompanion } from '../policies/payloadRefs';
import type { ResolvedSetting } from '../policies/resolver';
import { pkiAssetIdentifier } from '../pki/asset';
import type { AppleCatalogView } from './catalog';

// =============================================================================
// The Apple compilation (docs: modele-donnees-mdm §7.4, §7.9): the settings a
// resolution retained for one device, grouped by artifact key, become the
// bodies of the artifacts to deliver. Only what is available and not removed
// is compiled; several keyed setting keys of a type make one artifact.
//   ddm      { Type, Identifier, Payload }                     a declaration
//   profile  { PayloadIdentifier, PayloadDisplayName,
//              PayloadOrganization, PayloadContent: [
//                { PayloadType, values },
//                { PayloadType, ref, values }... ] }            a profile
//   setting  { Item, values }                                  a Settings item
// The secret references and the variables stay in the body: the secret and the
// value proper to a device exist at rendering only (render.ts). An artifact is
// addressed by content: hash = SHA-256 of the canonical JSON (RFC 8785) of
// { channel, type, identifier, body, encrypt }; the same settings give the same
// hash, for every device and every run. A profile that carries a secret
// reference, and every raw profile, is encrypted for the device (encrypt).
// A declaration never carries a secret (the validation refuses it; checked
// again here). What cannot be delivered as compiled is returned with its
// problems (a required key no policy brings, an identifier out of bounds): the
// artifact is then recorded in error, never sent.
// A profile whose values reference other items of the version ($payloadRef,
// lot P0-2, tranche T8) carries them after its own payload, each with its ref
// (the item id), sorted by ref: the companions the resolution passed on. The
// rendering gives each its PayloadUUID and puts it in place of the markers.
// Their secrets count (secretRefs, encrypt). A profile without a reference
// keeps the body it had before (one payload): the same hash, no delivery.
// A reference has no place in a declaration nor in a Settings item
// (compile:payload_ref).
// An app (apple:app[<identifier>], section 8.3, lot C4) is one artifact of its
// own: 'app:<identifier>' (the command InstallApplication: iTunesStoreID,
// ManagementFlags, Attributes, PurchaseMethod 1, the licence's kind, the managed
// configuration with its variables) or the declaration app.managed
// 'ddm:obg.cfg.pol-app.managed.<h12>' (AppStoreID, InstallBehavior with the
// licence's kind, IncludeInBackup, Attributes); the device's ownership and mode
// decide the licence (device or user), Removable (always true on a personal
// device) and the takeover (never in User Enrollment).
// An internal app (kind 'enterprise', P0-7 T6, §4.3, D13) is always the command:
// { Identifier, ManifestRef: '<app uuid>:<sha256 of the version>', ManagementFlags,
// Attributes, Configuration? }, without iTunesStoreID, PurchaseMethod nor licence
// (the licence gate lets a ManifestRef through); the rendering of each device puts
// the signed URL of its manifest in place of ManifestRef (render.ts, reconcile.ts),
// so the artifact has variables (rendered per device). Its hash covers the file:
// a new version published is a new artifact, installed again.
// A credential.identity item (lot P0-3, T4: a template of dynamic certificates)
// referenced by an identity key becomes the companion
//   { PayloadType: 'com.apple.security.scep'|'acme', ref,
//     credential: { template, snapshot } }
// whose snapshot (built by the caller from the template and its connector:
// options.credentialTemplates) holds no secret: the Challenge or the
// ClientIdentifier is put in at the rendering. Referenced by an anchor key (an
// array), it brings the anchors of its template, each a root companion of ref
// '<ref>:anchor:<n>' (anchorOf: <ref>); the rendering puts their UUIDs in place
// of the marker. Not referenced, it compiles alone: a profile that carries only
// the identity (and its anchors). The templates cited are credentialRefs
// (mdm_artifacts.credential_refs); such a profile is always encrypted. The
// snapshot is in the body, so a template changed is a new artifact.
// Pure: no database, no logger; the unit tests load it.
// =============================================================================

/**
 * Bumped when the form of the compiled bodies changes: every tenant is then resolved again (catalogRelease.ts).
 * 3 (P0-7 T6): the internal apps (ManifestRef). The bodies of the App Store apps, and of everything else, are the same
 * as with 2: the resolution this asks for delivers nothing again.
 * 4 (P0-3 T4): the credential.identity companions (SCEP, ACME, their anchors). Nothing else changes form.
 */
export const COMPILER_VERSION = 4;

export const SCEP_PAYLOAD_TYPE = 'com.apple.security.scep';
export const ACME_PAYLOAD_TYPE = 'com.apple.security.acme';
const ROOT_PAYLOAD_TYPE = 'com.apple.security.root';

/** What the compilation reads of a credential template (loaded by the caller: mdm/pki/compileFacts.ts). */
export interface CredentialTemplateCompileFacts {
  protocol: 'scep' | 'acme';
  /** The payload's values without any secret (buildScepSnapshot / buildAcmeSnapshot). */
  snapshot: Record<string, JsonValue>;
  /** The anchors of the template (the CA of its connector when include_ca_anchor, its extra anchor): base64 DER. */
  anchors: string[];
}

export interface CompiledArtifact {
  artifactKey: string;
  channel: ArtifactChannel;
  artifactType: string;
  identifier: string;
  body: Record<string, JsonValue>;
  hash: string;
  secretRefs: string[];
  hasVariables: boolean;
  encrypt: boolean;
  /** Setting keys that produced the artifact (device_artifacts.sources). */
  sources: string[];
  /** Why the artifact cannot be delivered as compiled (codes, never a value); empty: deliverable. */
  problems: string[];
  /** The credential templates the artifact cites (uuid, lower case, sorted): mdm_artifacts.credential_refs. */
  credentialRefs: string[];
}

export interface CompileOptions {
  /** PayloadOrganization of the profiles: the tenant's name. */
  organization: string;
  /** The device's ownership and management mode (the apps' licence, Removable, takeover); a company device by default. */
  device?: { ownership: string; mode: string };
  /** The credential templates of the tenant the settings cite (id lower case); absent or missing one: the artifact is
   *  in error (compile:credential_unavailable). */
  credentialTemplates?: ReadonlyMap<string, CredentialTemplateCompileFacts>;
}

/** Where a value references items: directly (an identity key) or as an element of an array (an anchor key). */
function refSitesOf(value: unknown, out: { identity: Set<string>; anchor: Set<string> }, inArray = false, depth = 0): void {
  if (depth > MAX_DEPTH || value === null || typeof value !== 'object') return;
  if (isPayloadRef(value)) {
    (inArray ? out.anchor : out.identity).add(value.$payloadRef.toLowerCase());
    return;
  }
  if (Array.isArray(value)) for (const v of value) refSitesOf(v, out, true, depth + 1);
  else for (const v of Object.values(value as Record<string, unknown>)) refSitesOf(v, out, false, depth + 1);
}

/** A value with each reference marker replaced by the identifier the map gives (unknown markers left as they are). */
function replaceRefs(value: JsonValue, by: ReadonlyMap<string, string>, depth = 0): JsonValue {
  if (depth > MAX_DEPTH || value === null || typeof value !== 'object') return value;
  if (isPayloadRef(value)) return by.get(value.$payloadRef.toLowerCase()) ?? value;
  if (Array.isArray(value)) return value.map((v) => replaceRefs(v, by, depth + 1));
  const out: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(value)) out[k] = replaceRefs(v, by, depth + 1);
  return out;
}

/** The payload of a credential template, never a secret. */
function credentialPayload(facts: CredentialTemplateCompileFacts, templateId: string, ref: string | null): Record<string, JsonValue> {
  return {
    PayloadType: facts.protocol === 'acme' ? ACME_PAYLOAD_TYPE : SCEP_PAYLOAD_TYPE,
    ...(ref !== null ? { ref } : {}),
    credential: { template: templateId, snapshot: facts.snapshot },
  };
}

/** The root companions of a template's anchors. */
function anchorPayloads(facts: CredentialTemplateCompileFacts, base: string, anchorOf: string | null): Array<Record<string, JsonValue>> {
  return facts.anchors.map((der, n) => ({
    PayloadType: ROOT_PAYLOAD_TYPE, ref: `${base}:anchor:${n}`, ...(anchorOf !== null ? { anchorOf } : {}),
    values: { PayloadCertificateFileName: `anchor-${n + 1}.cer`, PayloadContent: { $data: der } },
  }));
}

const templateIdOf = (values: Record<string, JsonValue> | undefined): string =>
  (typeof values?.templateId === 'string' ? values.templateId.toLowerCase() : '');

/** The artifact type of the app channel (mdm_artifacts.artifact_type). */
export const APP_ARTIFACT_TYPE = 'app.install';

const MAX_DEPTH = 64;

/** The secret references of a value, sorted, each once. */
export function secretRefsOf(value: unknown, out: Set<string> = new Set(), depth = 0): Set<string> {
  if (depth > MAX_DEPTH || value === null || typeof value !== 'object') return out;
  if (isSecretRef(value)) {
    out.add(value.$secret);
    return out;
  }
  for (const v of Array.isArray(value) ? value : Object.values(value as Record<string, unknown>)) secretRefsOf(v, out, depth + 1);
  return out;
}

const asObject = (v: JsonValue | undefined): Record<string, JsonValue> =>
  (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, JsonValue> : {});

/** The hash of an artifact: its content, nothing of a device. */
export function artifactHash(a: Pick<CompiledArtifact, 'channel' | 'artifactType' | 'identifier' | 'body' | 'encrypt'>): string {
  return sha256Hex(canonicalize({ channel: a.channel, type: a.artifactType, identifier: a.identifier, body: a.body, encrypt: a.encrypt }));
}

/**
 * compileApple(effective, catalog, options): the artifacts of the settings retained for one device (section 7.9),
 * sorted by artifact key. The device itself is not read: what depends on it was decided by the resolution (the
 * availability of each key) or is left to the rendering (variables, secrets).
 */
export function compileApple(effective: ResolvedSetting[], catalog: AppleCatalogView, options: CompileOptions): CompiledArtifact[] {
  const groups = new Map<string, ResolvedSetting[]>();
  const out: CompiledArtifact[] = [];
  for (const s of effective) {
    if (s.removed || s.availability.status !== 'available' || !s.artifactKey) continue;
    if (s.kind === 'app') {
      const a = compileApp(s, options);
      if (a) out.push(a);
      continue;
    }
    const g = groups.get(s.artifactKey);
    if (g) g.push(s); else groups.set(s.artifactKey, [s]);
  }
  for (const artifactKey of [...groups.keys()].sort()) {
    const settings = groups.get(artifactKey)!.sort((a, b) => (a.settingKey < b.settingKey ? -1 : a.settingKey > b.settingKey ? 1 : 0));
    const first = settings[0];
    const sep = artifactKey.indexOf(':');
    const channel = artifactKey.slice(0, sep) as ArtifactChannel;
    const identifier = artifactKey.slice(sep + 1);
    const type = first.type;
    const entry = catalog.entry(type);
    const problems: string[] = [];
    const credentialRefs = new Set<string>();
    // The values of the artifact: the keys of a keyed type gathered, else the values of the one item.
    const keyed = first.key !== null;
    const values: Record<string, JsonValue> = {};
    if (keyed) {
      for (const s of settings) if (s.key !== null && s.value !== undefined) values[s.key] = s.value;
      for (const k of entry?.keys ?? []) {
        if (k.required && k.name !== 'ANY' && !Object.prototype.hasOwnProperty.call(values, k.name)) problems.push(`compile:required:${k.name}`.slice(0, 120));
      }
    } else {
      Object.assign(values, asObject(first.value));
    }

    // The companions of the settings (the items their values reference), each once, sorted by ref.
    const companionsByRef = new Map<string, PayloadCompanion>();
    for (const s of settings) for (const c of s.companions ?? []) if (!companionsByRef.has(c.ref)) companionsByRef.set(c.ref, c);
    const companions = [...companionsByRef.values()].sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
    const refs = payloadRefsOf(values);
    // A declaration may reference credential identities only (lot P0-3, T9): each becomes the identifier of its asset.
    const ddmCredentialRefs = channel === 'ddm' && companions.length > 0 && companions.every((c) => c.type === CREDENTIAL_ITEM_TYPE)
      && [...refs].every((r) => companionsByRef.has(r));
    if ((refs.size > 0 || companions.length > 0) && !ddmCredentialRefs) {
      // Only a profile (not raw) embeds the payloads it references, and every marker must name one of them.
      if (channel !== 'profile' || type === RAW_PROFILE_TYPE || [...refs].some((r) => !companionsByRef.has(r))) problems.push('compile:payload_ref');
    }

    let body: Record<string, JsonValue>;
    let valuesPart: JsonValue = values;
    if (channel === 'ddm') {
      let payload: Record<string, JsonValue> = values;
      if (ddmCredentialRefs) {
        // The reference to a credential.identity item becomes the identifier of the DDM asset of its template for this
        // configuration (provider pki): the template is cited (credential_refs), so an issuance is prepared for it.
        const assetOf = new Map<string, string>();
        for (const c of companions) {
          const templateId = templateIdOf(c.values);
          if (!templateId) { problems.push('compile:credential_unavailable'); continue; }
          credentialRefs.add(templateId);
          if (!options.credentialTemplates?.get(templateId)) problems.push('compile:credential_unavailable');
          assetOf.set(c.ref, pkiAssetIdentifier(identifier, templateId));
        }
        payload = replaceRefs(values, assetOf) as Record<string, JsonValue>;
      }
      body = { Type: type, Identifier: identifier, Payload: payload };
      if (secretRefsOf(values).size > 0) problems.push('compile:secret_in_declaration');
    } else if (channel === 'profile' && type === RAW_PROFILE_TYPE) {
      const payloads = Array.isArray(values.payloads) ? values.payloads : [];
      const content = payloads.map((p) => {
        const { PayloadType, ...rest } = asObject(p);
        return { PayloadType: typeof PayloadType === 'string' ? PayloadType : '', values: rest };
      });
      if (content.length === 0 || content.some((p) => !p.PayloadType)) problems.push('compile:raw_profile');
      valuesPart = content;
      body = {
        PayloadIdentifier: identifier,
        PayloadDisplayName: typeof values.displayName === 'string' && values.displayName ? values.displayName : 'Imported profile',
        PayloadOrganization: options.organization, PayloadContent: content,
      };
    } else if (channel === 'profile' && type === CREDENTIAL_ITEM_TYPE) {
      // A credential identity not referenced (lot P0-3, T4): a profile of its own, the identity then its anchors.
      const templateId = templateIdOf(values);
      const facts = options.credentialTemplates?.get(templateId);
      if (templateId) credentialRefs.add(templateId);
      const content: JsonValue[] = facts ? [credentialPayload(facts, templateId, null), ...anchorPayloads(facts, templateId, null)]
        : [{ PayloadType: CREDENTIAL_ITEM_TYPE, credential: { template: templateId, snapshot: null } }];
      if (!facts) problems.push('compile:credential_unavailable');
      valuesPart = content;
      body = {
        PayloadIdentifier: identifier, PayloadDisplayName: entry?.title ?? type, PayloadOrganization: options.organization,
        PayloadContent: content,
      };
    } else if (channel === 'profile') {
      // The credential identities referenced (lot P0-3, T4): their SCEP or ACME payload where an identity key names
      // them, the root payloads of their anchors where an anchor key does.
      const sites = { identity: new Set<string>(), anchor: new Set<string>() };
      refSitesOf(values, sites);
      const payloads: Array<Record<string, JsonValue>> = [];
      for (const c of companions) {
        if (c.type !== CREDENTIAL_ITEM_TYPE) {
          payloads.push({ PayloadType: c.type, ref: c.ref, values: c.values });
          continue;
        }
        const templateId = templateIdOf(c.values);
        const facts = options.credentialTemplates?.get(templateId);
        if (templateId) credentialRefs.add(templateId);
        if (!facts) { problems.push('compile:credential_unavailable'); continue; }
        const identity = sites.identity.has(c.ref);
        if (identity) payloads.push(credentialPayload(facts, templateId, c.ref));
        if (sites.anchor.has(c.ref)) {
          // Only anchors and none to give: the marker would name nothing.
          if (!identity && facts.anchors.length === 0) problems.push('compile:credential_anchor');
          payloads.push(...anchorPayloads(facts, c.ref, c.ref));
        }
      }
      payloads.sort((a, b) => (String(a.ref) < String(b.ref) ? -1 : String(a.ref) > String(b.ref) ? 1 : 0));
      const content: JsonValue[] = [{ PayloadType: type, values }, ...payloads];
      if (companions.length) valuesPart = content;      // the companions' secrets and variables count
      body = {
        PayloadIdentifier: identifier, PayloadDisplayName: entry?.title ?? type, PayloadOrganization: options.organization,
        PayloadContent: content,
      };
    } else if (channel === 'setting') {
      body = { Item: type.startsWith(SETTING_TYPE_PREFIX) ? type.slice(SETTING_TYPE_PREFIX.length) : type, values };
    } else {
      continue;                                         // 'app': compileApp
    }
    if (!identifierFits(channel, identifier)) problems.push('compile:identifier');
    const secretRefs = [...secretRefsOf(valuesPart)].sort();
    // A credential's Challenge or ClientIdentifier is a secret put in at the delivery: always encrypted.
    const encrypt = channel === 'profile' && (type === RAW_PROFILE_TYPE || secretRefs.length > 0 || credentialRefs.size > 0);
    let hash: string;
    try {
      hash = artifactHash({ channel, artifactType: type, identifier, body, encrypt });
    } catch {
      // A value no canonical JSON holds (the validation refuses it at the write): nothing to address by content.
      continue;
    }
    out.push({
      artifactKey, channel, artifactType: type, identifier, body, hash, secretRefs, encrypt,
      hasVariables: variablesOf(valuesPart).length > 0,
      sources: settings.map((s) => s.settingKey),
      problems, credentialRefs: [...credentialRefs].sort(),
    });
  }
  return out.sort((a, b) => (a.artifactKey < b.artifactKey ? -1 : a.artifactKey > b.artifactKey ? 1 : 0));
}

const bool = (v: JsonValue | undefined, d: boolean): boolean => (typeof v === 'boolean' ? v : d);

/** The artifact of an app retained for a device (section 8.3); null when its key is not an app's. */
export function compileApp(s: ResolvedSetting, options: CompileOptions): CompiledArtifact | null {
  const artifactKey = s.artifactKey!;
  const sep = artifactKey.indexOf(':');
  const channel = artifactKey.slice(0, sep) as ArtifactChannel;
  const identifier = artifactKey.slice(sep + 1);
  const appId = s.instance ?? '';
  const o = asObject(s.value);
  const personal = options.device?.ownership === 'personal';
  const userEnrollment = options.device?.mode === 'user_enrollment';
  const removable = personal ? true : bool(o.removable, APPLE_APP_OPTION_DEFAULTS.removable);
  const removeOnUnenroll = bool(o.removeOnUnenroll, APPLE_APP_OPTION_DEFAULTS.removeOnUnenroll);
  const preventBackup = bool(o.preventBackup, APPLE_APP_OPTION_DEFAULTS.preventBackup);
  const takeOver = !userEnrollment && bool(o.takeOver, APPLE_APP_OPTION_DEFAULTS.takeOver);
  const config = o.config && typeof o.config === 'object' && !Array.isArray(o.config) ? o.config as Record<string, JsonValue> : null;
  // Per-app VPN (lot P0-2, tranche T7): Attributes.VPNUUID only when the options name one, so the body (and the hash) of
  // an app without it stays the same.
  const vpnUuid = typeof o.vpnUuid === 'string' && o.vpnUuid ? o.vpnUuid : null;
  const storeId = s.app?.storeId ?? null;
  const enterprise = s.app?.kind === 'enterprise';
  const problems: string[] = [];
  if (!enterprise && (!storeId || !/^[0-9]{1,20}$/.test(storeId))) problems.push('compile:store_id');
  if (config && secretRefsOf(config).size > 0) problems.push('compile:secret_in_app_config');
  const license = personal ? 'user' : 'device';
  let body: Record<string, JsonValue>;
  let artifactType: string;
  if (enterprise) {
    // An internal app (P0-7 T6, D13): the command only, its manifest named by the app and the file of the version.
    if (channel !== 'app') return null;
    artifactType = APP_ARTIFACT_TYPE;
    const version = s.app?.version ?? null;
    const appUuid = String(s.app?.appUuid ?? '').toLowerCase();
    if (!version || !/^[0-9a-f]{64}$/.test(version.sha256) || !/^[0-9a-f-]{36}$/.test(appUuid)) problems.push('compile:app_version');
    body = {
      Identifier: appId, ManifestRef: `${appUuid}:${version?.sha256 ?? ''}`,
      ManagementFlags: (removeOnUnenroll ? 1 : 0) | (preventBackup ? 4 : 0), Attributes: { Removable: removable, ...(vpnUuid ? { VPNUUID: vpnUuid } : {}) },
      ...(config ? { Configuration: config } : {}),
    };
    if (!identifierFits('app', identifier) || identifier !== appId) problems.push('compile:identifier');
    let hash: string;
    try {
      hash = artifactHash({ channel, artifactType, identifier, body, encrypt: false });
    } catch {
      return null;
    }
    // hasVariables: the URL of the manifest is rendered per device (signed for it).
    return { artifactKey, channel, artifactType, identifier, body, hash, secretRefs: [], encrypt: false, hasVariables: true, sources: [s.settingKey], problems, credentialRefs: [] };
  }
  if (channel === 'app') {
    artifactType = APP_ARTIFACT_TYPE;
    body = {
      Identifier: appId, iTunesStoreID: storeId && /^[0-9]{1,15}$/.test(storeId) ? Number(storeId) : 0,
      ManagementFlags: (removeOnUnenroll ? 1 : 0) | (preventBackup ? 4 : 0), Attributes: { Removable: removable, ...(vpnUuid ? { VPNUUID: vpnUuid } : {}) }, PurchaseMethod: 1,
      LicenseAssignment: license, ...(takeOver ? { ChangeManagementState: 'Managed' } : {}), ...(config ? { Configuration: config } : {}),
    };
    if (!identifierFits('app', identifier) || identifier !== appId) problems.push('compile:identifier');
  } else if (channel === 'ddm') {
    artifactType = APP_MANAGED_DECLARATION;
    body = {
      Type: APP_MANAGED_DECLARATION, Identifier: identifier,
      Payload: {
        AppStoreID: storeId ?? '', InstallBehavior: { Install: 'Required', License: { Assignment: license === 'user' ? 'User' : 'Device' } },
        IncludeInBackup: !preventBackup, Attributes: { Hideable: false, Lockable: false, ...(vpnUuid ? { VPNUUID: vpnUuid } : {}) },
      },
    };
    if (!identifierFits('ddm', identifier)) problems.push('compile:identifier');
  } else {
    return null;
  }
  const encrypt = false;
  let hash: string;
  try {
    hash = artifactHash({ channel, artifactType, identifier, body, encrypt });
  } catch {
    return null;
  }
  return {
    artifactKey, channel, artifactType, identifier, body, hash, secretRefs: [], encrypt,
    hasVariables: config ? variablesOf(config).length > 0 : false, sources: [s.settingKey], problems, credentialRefs: [],
  };
}
