import { createHash } from 'node:crypto';
import {
  CREDENTIAL_ITEM_TYPE, artifactOf, agentRequiredAppKey, isPayloadRef, settingKeyOf, settingKeysOf, variablesOf,
  LEGACY_AGENT_POLICY_ARTIFACT_KEY,
  type AgentTemplateVariable, type JsonValue, type MergeDescriptor, type PolicyContentV1, type SchemaEntry, type SettingKind,
} from '@obligarth/shared';
import { AMAPI_ARTIFACT_KEY } from '@obligarth/shared';
import { canonicalJson } from '../../audit/canonical';
import type { AppleCatalogView } from '../apple/catalog';
import { androidContributions } from '../android/contributions';
import { legacyAgentContributions } from '../legacyAgent/contributions';
import { payloadRefsOf, type PayloadCompanion } from './payloadRefs';

export { payloadRefsOf, type PayloadCompanion };

// =============================================================================
// What a resource brings to the resolution (docs: modele-donnees-mdm §7.3,
// §7.4, §7.6 step 3): the setting keys of each item of a policy version, with
// the hash of the value (SHA-256 of the canonical JSON: sorted keys, no
// whitespace), the artifact it goes to and what its availability depends on
// (variables, assets). Computed once per published version (immutable), never
// per device. A secret stays a reference and a variable a template: the hash
// never derives from a secret nor from a device's value.
// A value that references other items of the version ({"$payloadRef"}, lot
// P0-2, tranche T8) carries them as companions, copied from the same version
// (never from another policy): they are delivered in the same profile, and its
// hash covers them (a PKCS #12 changed changes the hash of every payload that
// references it). The hash of a value without a reference is the hash of the
// value alone, as before: no artifact is delivered again for it. A PKCS #12 an
// item of the version references contributes nothing of its own (D-P02-6: no
// second copy of its private key); a root or a PKCS #1 still does.
// =============================================================================

/** The types an item referenced by another item of the version no longer contributes alone (D-P02-6). */
// A credential identity referenced (lot P0-3, T4) is delivered with the payload naming it only: a second profile would
// enrol a second certificate.
const EMBEDDED_ONLY_TYPES: ReadonlySet<string> = new Set(['com.apple.security.pkcs12', CREDENTIAL_ITEM_TYPE]);

export interface Contribution {
  settingKey: string;
  type: string;
  /** 'android': a key of the Android section (android:<field>, android:app[<package>], android:onc[<GUID>]), delivered
   *  as the artifact amapi:policy by the Android module (lot AN-A2). 'agent': a key of the section of the bridge agent
   *  (agent:*), delivered as the artifact agent:policy by its module (lot PONT-POL). */
  kind: SettingKind | 'android' | 'agent';
  /** Keyed types: the top-level key. */
  key: string | null;
  /** Collections and raw profiles: the instance. */
  instance: string | null;
  /** Null for an app (its artifact depends on the device, section 8.3). */
  artifactKey: string | null;
  valueHash: string;
  /** The value the key brings (keyed: the key's value; else the item's values), as the version stores it: secrets
   *  as references, variables as templates. Absent for a tombstone. Read by the compilation only (section 7.9):
   *  never stored with the effective state, never logged. */
  value?: JsonValue;
  removed: boolean;
  /** Known variables of the value, resolved per device at rendering (device.custom.<name>: agent templates only). */
  variables: AgentTemplateVariable[];
  /** A declaration key referencing an asset (refused at the MVP). */
  requiresAsset: boolean;
  /** The items of the version the value references ($payloadRef), sorted by ref; absent when it references none.
   *  Read by the compilation only, like the value. */
  companions?: PayloadCompanion[];
  /** Apps: the identifier and the options of the assignment. install (P0-7 T3): 'available', offered in self-service,
   *  installed only on an active request of the device (ResolutionInput.selfService), always by the command. */
  app?: {
    identifier: string; config: boolean; takeOver: boolean; supportedPlatforms: string[]; storeId: string | null;
    install: 'required' | 'available';
    /** The kind of the app (apps.kind); absent: an App Store app (rows and tests before P0-7 T6). */
    kind?: string;
    /** An internal app ('enterprise', P0-7 T6): its uuid and the version to deliver (null: none, the compilation
     *  refuses it). */
    appUuid?: string;
    version?: AppVersionRef | null;
  };
}

/** The version of an internal app the resolution delivers (P0-7 T6, §4.3): the published one; without one, the last
 *  withdrawn (withdrawn true), so that a withdrawal uninstalls nothing (D7, §4.3). */
export interface AppVersionRef {
  uuid: string;
  sha256: string;
  bundleVersion: string;
  minimumOsVersion: string | null;
  /** 'enterprise' (every device) or 'ad_hoc' (the UDIDs of provisionedUdids only). */
  profileKind: string | null;
  provisionedUdids: string[];
  withdrawn: boolean;
}

const REMOVED_HASH = createHash('sha256').update('{"$remove":true}').digest('hex');

/** SHA-256 of the canonical JSON of a value. */
export function valueHashOf(value: unknown): string {
  return createHash('sha256').update(canonicalJson(value === undefined ? null : value)).digest('hex');
}

/** Does a value of a declaration use a key that references an asset Obligarth does not serve? A reference to a
 *  credential.identity item is served as a DDM asset (lot P0-3, T9), the validation accepted it where the overlay allows. */
function usesAsset(entry: SchemaEntry | undefined, key: string | null, value: unknown): boolean {
  if (!entry || entry.family !== 'declaration' || value === undefined) return false;
  const names = key !== null ? [key] : Object.keys((value ?? {}) as Record<string, unknown>);
  const at = (n: string): unknown => (key !== null ? value : (value as Record<string, unknown> | null)?.[n]);
  return names.some((n) => entry.keys.find((k) => k.name === n)?.assetReference === true && !isPayloadRef(at(n)));
}

/** The contributions of the content of a policy version. Items whose type the catalog no longer knows still
 *  contribute (their keys turn out 'schema_unknown'): the resolution never drops a published setting silently. */
export function policyContributions(content: PolicyContentV1, catalog: AppleCatalogView, policyUuid: string): Contribution[] {
  const out: Contribution[] = [];
  const seen = new Set<string>();
  const appleItems = content.sections?.apple?.items ?? [];
  // The items of the version by id (the targets of the references), and those an item references.
  const byId = new Map<string, (typeof appleItems)[number]>();
  for (const item of appleItems) if (typeof item.id === 'string' && !item.remove) byId.set(item.id.toLowerCase(), item);
  const referenced = new Set<string>();
  for (const item of appleItems) if (!item.remove) payloadRefsOf(item.values, referenced);
  const companionsOf = (value: unknown): PayloadCompanion[] => [...payloadRefsOf(value)].sort().flatMap((ref) => {
    const target = byId.get(ref);
    return target ? [{ ref, type: target.type, values: target.values ?? {} }] : [];   // the validation refuses a dangling one
  });
  for (const item of appleItems) {
    if (EMBEDDED_ONLY_TYPES.has(item.type) && typeof item.id === 'string' && referenced.has(item.id.toLowerCase())) continue;
    const d: MergeDescriptor = catalog.descriptor(item.type) ?? { kind: 'profile_payload', merge: 'atomic' };
    const keys = settingKeysOf(item, d);
    if ('error' in keys) continue;   // refused at the validation; a version never holds one
    const entry = catalog.entry(item.type);
    for (const part of keys.parts) {
      if (seen.has(part.settingKey)) continue;
      seen.add(part.settingKey);
      const art = artifactOf(item.type, d, part.instance, { policyUuid, itemId: item.id });
      const companions = part.remove || part.value === undefined ? [] : companionsOf(part.value);
      const variables = part.remove ? [] : variablesOf(part.value);
      for (const c of companions) for (const v of variablesOf(c.values)) if (!variables.includes(v)) variables.push(v);
      out.push({
        settingKey: part.settingKey,
        type: item.type,
        kind: d.kind,
        key: part.key,
        instance: part.instance,
        artifactKey: `${art.channel}:${art.identifier}`,
        // With companions, the hash covers them; without, it is the value's alone (the hash of every value published
        // before the references, so nothing is delivered again).
        valueHash: part.remove ? REMOVED_HASH : companions.length ? valueHashOf({ value: part.value, companions }) : valueHashOf(part.value),
        ...(part.remove || part.value === undefined ? {} : { value: part.value }),
        ...(companions.length ? { companions } : {}),
        removed: part.remove,
        variables,
        requiresAsset: part.remove ? false : usesAsset(entry, part.key, part.value),
      });
    }
  }
  // The Android section (android-amapi §9.2; lot AN-A2): one key per top-level field, app and ONC network.
  for (const a of androidContributions(content.sections?.android)) {
    if (seen.has(a.settingKey)) continue;
    seen.add(a.settingKey);
    out.push({
      settingKey: a.settingKey, type: 'android', kind: 'android', key: null, instance: null, artifactKey: AMAPI_ARTIFACT_KEY,
      valueHash: a.valueHash, value: a.value, removed: false, variables: a.variables, requiresAsset: false,
    });
  }
  // The section of the bridge agent (lot PONT-POL §5.3): one key per file, network, kiosk, field and CA.
  for (const a of legacyAgentContributions(content.sections?.legacyAgent)) {
    if (seen.has(a.settingKey)) continue;
    seen.add(a.settingKey);
    out.push({
      settingKey: a.settingKey, type: 'legacyAgent', kind: 'agent', key: null, instance: null,
      artifactKey: LEGACY_AGENT_POLICY_ARTIFACT_KEY, valueHash: a.valueHash, value: a.value, removed: false,
      variables: a.variables, requiresAsset: false,
    });
  }
  return out;
}

/** The contribution of an app assignment (section 8.2): apple:app[<identifier>], its options as the value. The value
 *  holds options.install: two assignments of one app at the same rank and priority, one 'required' and the other
 *  'available', have different value hashes, so they are a conflict like any other (the winner, the first by the
 *  resolution's order, decides the mode): that is intended (P0-7 T3), the console shows the conflict. */
export function appContribution(app: {
  identifier: string; supportedPlatforms: string[]; storeId?: string | null; kind?: string; uuid?: string; version?: AppVersionRef | null;
}, options: Record<string, JsonValue>): Contribution {
  const d: MergeDescriptor = { kind: 'app', merge: 'atomic' };
  const enterprise = app.kind === 'enterprise';
  return {
    settingKey: settingKeyOf('app', d, { instance: app.identifier }),
    type: 'app',
    kind: 'app',
    key: null,
    instance: app.identifier,
    artifactKey: null,
    // An internal app (P0-7 T6): the hash covers the file of the version delivered, so that a new version published
    // changes the artifact and installs it again; an App Store app keeps the hash of its options alone.
    valueHash: enterprise ? valueHashOf({ options, version: app.version?.sha256 ?? null }) : valueHashOf(options),
    value: options,
    removed: false,
    variables: variablesOf(options.config ?? null),
    requiresAsset: false,
    app: {
      identifier: app.identifier,
      config: options.config !== undefined && options.config !== null,
      takeOver: options.takeOver === true,
      supportedPlatforms: app.supportedPlatforms,
      storeId: app.storeId ?? null,
      // Stored options always carry install (normalizeAppOptions); an older row without it is a required app.
      install: options.install === 'available' ? 'available' : 'required',
      ...(app.kind ? { kind: app.kind } : {}),
      ...(enterprise ? { appUuid: app.uuid ?? '', version: app.version ?? null } : {}),
    },
  };
}

/**
 * The contribution of an assignment of an APK of the bridge agent (kind 'apk', P0-7 T8, §4.4): the key
 * agent:requiredApp[<package>] a policy's requiredApps brings too (same rank and priority rules between them), kind
 * 'agent', never compiled for the agent (isServerOnlyAgentKey, policyChannel.ts): the server installs it
 * (legacyAgent/requiredApps.ts), reading the app's published version at each pass. Its value names the app only, so a
 * new version published never changes the hash (nothing written again: the job reads the version, and a new versionCode
 * installs again by the minVersion rule).
 */
export function apkAppContribution(app: { id: number; tenantId: number; identifier: string }): Contribution {
  const value = { source: 'catalog', appId: app.id, appTenantId: app.tenantId } as JsonValue;
  return {
    settingKey: agentRequiredAppKey(app.identifier), type: 'legacyAgent', kind: 'agent', key: null, instance: null,
    artifactKey: LEGACY_AGENT_POLICY_ARTIFACT_KEY, valueHash: valueHashOf(value), value, removed: false, variables: [], requiresAsset: false,
  };
}

export { REMOVED_HASH };
