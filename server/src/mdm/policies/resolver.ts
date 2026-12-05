import {
  AGENT_APPCONFIG_KEY_PREFIX, AGENT_CUSTOM_VARIABLE_PREFIX, AGENT_GRANT_KEY_PREFIX, AGENT_SCREEN_LOCK_KEY, LEGACY_AGENT_GRANT_MIN_VERSION_CODE, AGENT_WIPE_KEY, ANDROID_MODES, SITE_VARIABLE_PREFIX, APP_MANAGED_DECLARATION,
  LEGACY_AGENT_APPCONFIG_MIN_VERSION_CODE, LEGACY_AGENT_SCREENLOCK_MIN_VERSION_CODE, appArtifactKey, availability, versionNum,
  type AgentTemplateVariable, type AssignmentTargetScope, type EffectiveSetting, type JsonValue, type PolicyVariable, type SettingAvailability, type SettingConflictEntry,
  type SettingKind, type SourceScope, CREDENTIAL_ITEM_TYPE,
} from '@obligarth/shared';
import type { AppleCatalogView } from '../apple/catalog';
import type { DeviceCredentialIssuance } from '../pki/context';
import { appleCredentialDeliverer, type DeliveryTemplate } from '../pki/deliverers';
import { apkAppContribution, appContribution, type AppVersionRef, type Contribution } from './contributions';
import type { PayloadCompanion } from './payloadRefs';
import { androidAppContribution } from '../../android/apps/appPolicy';

/** The contribution of an assignment of an Android app (android-amapi §9.6): the key android:app[<package>], its
 *  ApplicationPolicy built from the options of the assignment (checked and sealed by the batch), in amapi:policy.
 *  Used by the resolution and by the conflicts at write time (conflicts.ts). */
export function androidAppAssignmentContribution(packageName: string, options: Record<string, JsonValue>): Contribution {
  const x = androidAppContribution(packageName, options);
  return {
    settingKey: x.settingKey, type: 'android', kind: 'android', key: null, instance: null, artifactKey: x.artifactKey,
    valueHash: x.valueHash, value: x.value, removed: false, variables: x.variables, requiresAsset: false,
  };
}

// =============================================================================
// The resolution (docs: modele-donnees-mdm §7.6), a pure function: for each
// device, the setting keys retained with their provenance, availability and
// conflicts. One rule of inheritance:
//   1. scopes of the device: the device (rank 0), each group of its group's
//      ancestry from the nearest (rank 1 + depth), each dynamic group it is a
//      member of (rank 1, the rank of its own static group: P0-5 D1, their
//      assignments carry an explicit priority), the tenant (rank 10 000);
//   2. a resource excluded at any scope of the device does not contribute;
//   3. each remaining inclusion brings the keys of the resource (the published
//      version of a policy, an app);
//   4. by key, the first of (rank, priority, resource) ascending wins;
//      contributions of the winner's rank and priority with another value
//      hash are conflicts (refused at the write, broken here, listed);
//   5. a winning tombstone retains the key as removed;
//   6. the availability of the key for the device (section 7.8).
// The same function serves the writer (section 7.10) and the impact preview
// (section 7.11): both run it on what the loader read.
// =============================================================================

/** smartGroup: a dynamic group ranks as the static group the device is directly in (groupBase: P0-5 D1, coordination C13). */
export const RANK = { device: 0, groupBase: 1, smartGroup: 1, tenant: 10_000, library: 20_000 } as const;

export interface ResolutionDevice {
  id: number;
  uuid: string;
  label: string;
  groupId: number | null;
  platform: string;
  /** devices.management_channel (apple_mdm, amapi, legacy_agent): the artifact providers serve by channel (lot AN-P);
   *  absent for a fictitious device (the enrollment policy of a profile). */
  channel?: string;
  osVersion: string | null;
  mode: string;
  supervised: boolean;
  ownership: string;
  serialNumber: string | null;
  udid: string | null;
  modelName: string | null;
  ddmEnabled: boolean;
  /** Declaration types of management.client-capabilities; null until reported. */
  declarationTypes: string[] | null;
  endUser: { email: string | null; displayName: string | null; managedAppleAccount: string | null; externalId: string | null } | null;
  /** The dynamic groups the device is a member of (smart_group_members, P0-5 T6), by id; absent: none (a fictitious
   *  device, an enrollment policy). */
  smartGroupIds?: number[];
  /** devices.custom_fields, string values only (64 keys at most): the {{device.custom.<name>}} of the bridge agent's
   *  file templates (lot PONT-POL); absent: none. */
  customFields?: Record<string, string>;
  /** The bridge agent's key withdrawn (legacy_agent_devices.revoked_at): its agent:* keys stop applying (D5). */
  revoked?: boolean;
  /** The version code of the bridge agent (legacy_agent_devices.agent_version_code): a family newer than the agent
   *  does not apply (agent:appconfig:<id> before 1.4.2, agent_too_old); absent: unknown, as too old. */
  agentVersionCode?: number | null;
  /** The site of the device (lot P1-SITE): {{site.…}}, and the fallback of {{device.custom.<name>}}; absent: none. */
  site?: { code: string; name: string; city: string | null; values: Record<string, string> } | null;
  /** The live credential issuances of the device (lot P0-3, T5: mdm/pki/context.ts), for the rendering of the profiles
   *  that cite a template; absent: none. */
  credentials?: DeviceCredentialIssuance[];
}

export interface ResolutionAssignment {
  id: number;
  resourceType: 'policy' | 'app';
  resourceId: number;
  resourceTenantId: number;
  targetScope: AssignmentTargetScope;
  targetId: number | null;
  mode: 'include' | 'exclude';
  priority: number;
  options: Record<string, JsonValue>;
}

export interface ResolvedResource {
  type: 'policy' | 'app';
  id: number;
  tenantId: number;
  /** The published version of a policy; null for an app. */
  versionId: number | null;
  name: string;
  /** A policy's contributions (an app's are built per assignment, its options being the value). */
  contributions: Contribution[];
  /** platformFamily android (lot AN-C1, raccord of AN-E1): an app of the tenant's Android catalog, which brings the key
   *  android:app[<package>] (delivered in amapi:policy), never apple:app[…]. */
  app?: {
    identifier: string; supportedPlatforms: string[]; storeId: string | null; platformFamily?: 'apple' | 'android';
    /** apps.kind and apps.uuid; an internal app ('enterprise', P0-7 T6) carries the version to deliver (loader.ts). */
    kind?: string;
    uuid?: string;
    version?: AppVersionRef | null;
  };
}

export interface ResolutionInput {
  tenantId: number;
  tenant: { name: string; slug: string };
  devices: ResolutionDevice[];
  /** For each group: its ancestors with their depth (the group itself at depth 0), from the closure. */
  groupAncestors: Map<number, Array<{ groupId: number; depth: number }>>;
  assignments: ResolutionAssignment[];
  /** Resources by resourceKey(type, tenantId, id). */
  resources: Map<string, ResolvedResource>;
  catalog: AppleCatalogView;
  /** The active self-service requests of the devices (app_install_requests, P0-7 T3), as selfServiceKey(device, app
   *  tenant, app): an app assigned with install 'available' goes to a device only when it is here. Filled by the
   *  loader (loadDevices) for the resolution and for the impact preview alike; absent: no request. */
  selfService?: ReadonlySet<string>;
  /** The live certificate templates whose delivery depends on the device (ACME: iOS and iPadOS 16+, P0-3 T8), by id
   *  (lower case). Filled by loadPolicyState; absent: no template gates its items. */
  credentialTemplates?: ReadonlyMap<string, DeliveryTemplate>;
}

/** The minimum OS shown with os_too_old for an ACME certificate (the detail of the reason). */
export const ACME_MIN_OS_DETAIL = '16.0';

/** The templates an Apple contribution cites: a standalone credential.identity item, or the companions it embeds. */
function citedTemplates(c: Contribution): string[] {
  const ids: string[] = [];
  const add = (v: unknown) => {
    const id = v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>).templateId : undefined;
    if (typeof id === 'string') ids.push(id.toLowerCase());
  };
  if (c.type === CREDENTIAL_ITEM_TYPE) add(c.value);
  for (const comp of c.companions ?? []) if (comp.type === CREDENTIAL_ITEM_TYPE) add(comp.values);
  return ids;
}

/** Whether every template an Apple contribution cites can reach the device (P0-3 T8): an ACME certificate under
 *  iOS/iPadOS 16 gives os_too_old, on another platform not_applicable. null: nothing gates it. */
function credentialAvailability(input: ResolutionInput, d: ResolutionDevice, c: Contribution): SettingAvailability | null {
  if (!input.credentialTemplates?.size || c.removed) return null;
  for (const id of citedTemplates(c)) {
    const t = input.credentialTemplates.get(id);
    if (!t) continue;
    const v = appleCredentialDeliverer.canDeliver({ platform: d.platform, osVersion: d.osVersion }, t);
    if (v.ok) continue;
    if (v.reason === 'os_too_old') return { status: 'not_applicable', reason: 'os_too_old', detail: ACME_MIN_OS_DETAIL };
    return { status: 'not_applicable', reason: 'platform_unsupported' };
  }
  return null;
}

/** The key of a self-service request in ResolutionInput.selfService. */
export const selfServiceKey = (deviceId: number, appTenantId: number, appId: number): string => `${deviceId}:${appTenantId}:${appId}`;

/** A retained setting, with what the writer and the impact preview need besides the stored row. */
export interface ResolvedSetting extends EffectiveSetting {
  type: string;
  kind: SettingKind | 'android' | 'agent';
  key: string | null;
  instance: string | null;
  /** The winning value (secrets as references, variables as templates); absent for a tombstone. For the
   *  compilation (section 7.9): never written with the effective state. */
  value?: JsonValue;
  /** The items of the version the winning value references ($payloadRef; lot P0-2, tranche T8), passed on like the
   *  value: for the compilation only, never written with the effective state. */
  companions?: PayloadCompanion[];
  /** An app: its App Store id (the compilation's iTunesStoreID / AppStoreID); an internal app (kind 'enterprise', P0-7
   *  T6): its uuid and the version to deliver (the compilation's ManifestRef). */
  app?: { storeId: string | null; kind?: string; appUuid?: string; version?: AppVersionRef | null };
}

export interface DeviceResolution { deviceId: number; settings: ResolvedSetting[] }
export interface ResolutionOutput { tenantId: number; devices: DeviceResolution[] }

export const resourceKey = (type: string, tenantId: number, id: number): string => `${type}:${tenantId}:${id}`;
const targetKey = (scope: string, id: number | null): string => `${scope}:${id ?? ''}`;

interface Candidate {
  c: Contribution;
  res: ResolvedResource;
  a: ResolutionAssignment;
  scope: SourceScope;
  scopeId: number | null;
  rank: number;
}

const compareCandidates = (x: Candidate, y: Candidate): number =>
  x.rank - y.rank || x.a.priority - y.a.priority
  || (x.res.type < y.res.type ? -1 : x.res.type > y.res.type ? 1 : 0)
  || x.res.tenantId - y.res.tenantId || x.res.id - y.res.id || x.a.id - y.a.id;

/** The value of a variable for a device; null when it has none (absent, or empty). A custom field of the device
 *  ({{device.custom.<name>}}) is read only for a setting of the bridge agent (kind 'agent', lot PONT-POL §5.4): the
 *  device's own field, else the value of the same key of its site (lot P1-SITE §2.2: a device enrolled without the
 *  MobiControl import has no field, its site has the value). The variables of the site ({{site.code}}, {{site.name}},
 *  {{site.city}}, {{site.<key>}}) are the bridge agent's only too. */
export function variableValue(name: PolicyVariable | AgentTemplateVariable, d: ResolutionDevice, tenant: { name: string; slug: string },
  kind?: string): string | null {
  const text = (v: unknown): string | null => (typeof v === 'string' && v.trim() !== '' ? v : null);
  const siteValue = (k: string): string | null => (d.site && Object.prototype.hasOwnProperty.call(d.site.values, k) ? text(d.site.values[k]) : null);
  if (name.startsWith(AGENT_CUSTOM_VARIABLE_PREFIX)) {
    if (kind !== 'agent') return null;
    const k = name.slice(AGENT_CUSTOM_VARIABLE_PREFIX.length);
    return text(d.customFields?.[k]) ?? siteValue(k);
  }
  if (name.startsWith(SITE_VARIABLE_PREFIX)) {
    if (kind !== 'agent' || !d.site) return null;
    const k = name.slice(SITE_VARIABLE_PREFIX.length);
    if (k === 'code') return text(d.site.code);
    if (k === 'name') return text(d.site.name);
    if (k === 'city') return text(d.site.city);
    return siteValue(k);
  }
  const v = ((): string | null | undefined => {
    switch (name) {
      case 'device.uuid': return d.uuid;
      case 'device.name': return d.label;
      case 'device.serial_number': return d.serialNumber;
      case 'device.udid': return d.udid;
      case 'device.model': return d.modelName;
      case 'user.email': return d.endUser?.email;
      case 'user.display_name': return d.endUser?.displayName;
      case 'user.managed_apple_account': return d.endUser?.managedAppleAccount;
      case 'user.external_id': return d.endUser?.externalId;
      case 'tenant.name': return tenant.name;
      case 'tenant.slug': return tenant.slug;
      default: return null;
    }
  })();
  return typeof v === 'string' && v.trim() !== '' ? v : null;
}

/** Does an app go to this device by the declaration app.managed (section 8.3, DM15)? iOS or iPadOS 17.2 and
 *  later, DDM active, no managed configuration, no takeover, and the declaration not left out of what the device
 *  announced (management.client-capabilities, INT-INTC-R7): a device that reported its declaration types without
 *  app.managed gets the command InstallApplication, as a device under 17.2 does. Types not reported yet (null): the
 *  declaration, which waits for the report (a report that changes them asks for the resolution again, ddm/status.ts).
 *  An app offered in self-service (install 'available', P0-7 D2 A) always goes by the command, once requested. An
 *  internal app (kind 'enterprise', P0-7 D13) too: the command and its ManifestURL, the DDM AppManaged comes with the
 *  assets. */
export function appViaDeclaration(d: ResolutionDevice, app: NonNullable<Contribution['app']>): boolean {
  const v = versionNum(d.osVersion);
  return (d.platform === 'ios' || d.platform === 'ipados') && v !== null && v >= 17_002_000 && d.ddmEnabled
    && app.install !== 'available' && app.kind !== 'enterprise'
    && !app.config && !app.takeOver
    && (d.declarationTypes === null || d.declarationTypes.includes(APP_MANAGED_DECLARATION));
}

function availabilityOf(input: ResolutionInput, d: ResolutionDevice, c: Contribution, res: ResolvedResource): SettingAvailability {
  const unresolved = c.variables.find((v) => variableValue(v, d, input.tenant, c.kind) === null) ?? null;
  // A key of the bridge agent (lot PONT-POL §5.4): the devices of the channel legacy_agent only, their agent not
  // revoked (D5); the wipe threshold on corporate devices only (B3). Its own section: the android kind stays AMAPI's.
  if (c.kind === 'agent') {
    // An APK of the catalog (P0-7 T8): installed by the bridge agent only; any other channel (AMAPI, Apple) cannot.
    if (d.channel !== 'legacy_agent') return { status: 'not_applicable', reason: res.type === 'app' ? 'channel_unsupported' : 'platform_unsupported' };
    if (d.revoked) return { status: 'not_applicable', reason: 'device_revoked' };
    if (c.settingKey === AGENT_WIPE_KEY && d.ownership !== 'corporate') return { status: 'not_applicable', reason: 'ownership_forbidden' };
    // The managed configuration of apps (lot P1-QR §6 ter): agent 1.4.2 and later; an older one is never sent appConfigs.
    if (c.settingKey.startsWith(AGENT_APPCONFIG_KEY_PREFIX) && (d.agentVersionCode ?? 0) < LEGACY_AGENT_APPCONFIG_MIN_VERSION_CODE) {
      return { status: 'not_applicable', reason: 'agent_too_old', detail: '1.4.2' };
    }
    // The screen lock PIN (agent:screenLock): agent 1.5.3 and later; an older one is never sent screenLock.
    if (c.settingKey === AGENT_SCREEN_LOCK_KEY && (d.agentVersionCode ?? 0) < LEGACY_AGENT_SCREENLOCK_MIN_VERSION_CODE) {
      return { status: 'not_applicable', reason: 'agent_too_old', detail: '1.5.3' };
    }
    // A runtime permission grant (agent:grant[...], agent 1.4.0): the owner of the device only. A device the agent only
    // administers gets it from the bench station (by ADB), never from its policy: the agent would hold it pending_owner.
    if (c.settingKey.startsWith(AGENT_GRANT_KEY_PREFIX)) {
      if ((d.agentVersionCode ?? 0) < LEGACY_AGENT_GRANT_MIN_VERSION_CODE) return { status: 'not_applicable', reason: 'agent_too_old', detail: '1.4.0' };
      if (d.mode !== 'device_owner') return { status: 'not_applicable', reason: 'enrollment_type_unsupported', detail: 'device_owner' };
    }
    if (unresolved) return { status: 'not_applicable', reason: 'variable_unresolved', detail: unresolved };
    return { status: 'available' };
  }
  // An Android key (lot AN-A2): the devices of the channel amapi only, known by their mode (the bridge agent, channel
  // legacy_agent, is 'device_admin' or 'device_owner' (lot BANC), never an AMAPI mode: its policies are the section
  // legacyAgent above, kind 'agent', chosen by the channel); the compilation of
  // the Android module checks each field against the device (API level, mode, ownership: mdm/android/availability.ts).
  if (c.kind === 'android') {
    if (d.platform !== 'android' || !(ANDROID_MODES as readonly string[]).includes(d.mode)) {
      return { status: 'not_applicable', reason: 'platform_unsupported' };
    }
    if (unresolved) return { status: 'not_applicable', reason: 'variable_unresolved', detail: unresolved };
    return { status: 'available' };
  }
  if (c.kind === 'app' && c.app) {
    if (c.app.supportedPlatforms.length > 0 && !c.app.supportedPlatforms.includes(d.platform)) {
      return { status: 'not_applicable', reason: 'platform_unsupported' };
    }
    // Offered in self-service (P0-7 T3), after the platform check (an app the device cannot run is never offered):
    // without an active request of the device, offered only: no artifact, no licence asked (the compilation and the
    // licence gate ignore what is not 'available'). Requested: the same availability as a required app.
    if (c.app.install === 'available' && !input.selfService?.has(selfServiceKey(d.id, res.tenantId, res.id))) {
      return { status: 'not_applicable', reason: 'self_service_offered' };
    }
    // An internal app (P0-7 T6, critère 7): the minimum OS of the version delivered, and the devices of an ad hoc
    // profile only (the UDIDs it lists, compared without case). An OS not reported yet is not held too old.
    if (c.app.kind === 'enterprise' && c.app.version) {
      const v = c.app.version;
      const min = v.minimumOsVersion ? versionNum(v.minimumOsVersion) : null;
      const os = versionNum(d.osVersion);
      if (min !== null && os !== null && os < min) return { status: 'not_applicable', reason: 'os_too_old', detail: v.minimumOsVersion! };
      if (v.profileKind === 'ad_hoc') {
        const udid = (d.udid ?? '').toLowerCase();
        if (!udid || !v.provisionedUdids.some((u) => u.toLowerCase() === udid)) return { status: 'not_applicable', reason: 'device_not_provisioned' };
      }
    }
    if (appViaDeclaration(d, c.app)) {
      return availability(input.catalog.entry(APP_MANAGED_DECLARATION) ?? APP_MANAGED_FALLBACK, null, facts(d),
        { unresolvedVariable: unresolved });
    }
    if (unresolved) return { status: 'not_applicable', reason: 'variable_unresolved', detail: unresolved };
    return { status: 'available' };
  }
  const gated = credentialAvailability(input, d, c);
  if (gated) return gated;
  const entry = input.catalog.entry(c.type);
  const key = c.key !== null ? input.catalog.key(c.type, c.key) ?? null : null;
  return availability(entry, key, facts(d), {
    forbiddenOwnerships: input.catalog.overlay(c.type).forbiddenOwnerships,
    requiresAsset: c.requiresAsset,
    unresolvedVariable: unresolved,
  });
}

/** The declaration app.managed when the catalog does not carry it: iOS 17.2, supervised or device enrollment, or
 *  User Enrollment (section 8.3). */
const APP_MANAGED_FALLBACK = {
  type: APP_MANAGED_DECLARATION, family: 'declaration' as const, title: 'Managed app', apply: 'multiple' as const, keys: [],
  os: { iOS: { introduced: '17.2', enrollments: ['supervised' as const, 'device' as const, 'user' as const] } },
};

const facts = (d: ResolutionDevice) => ({
  platform: d.platform, osVersion: d.osVersion, mode: d.mode, supervised: d.supervised, ownership: d.ownership,
  declarationTypes: d.declarationTypes,
});

/** The scopes of a device, from the nearest (its dynamic groups after its static ancestry, by id: the order of the scopes
 *  decides nothing, the candidates are sorted by rank and priority). */
export function scopesOf(d: ResolutionDevice, groupAncestors: ResolutionInput['groupAncestors']):
  Array<{ scope: SourceScope; scopeId: number | null; target: string; rank: number }> {
  const out: Array<{ scope: SourceScope; scopeId: number | null; target: string; rank: number }> = [
    { scope: 'device', scopeId: d.id, target: targetKey('device', d.id), rank: RANK.device },
  ];
  if (d.groupId !== null) {
    const ancestors = groupAncestors.get(d.groupId) ?? [{ groupId: d.groupId, depth: 0 }];
    for (const g of [...ancestors].sort((a, b) => a.depth - b.depth)) {
      out.push({ scope: 'group', scopeId: g.groupId, target: targetKey('group', g.groupId), rank: RANK.groupBase + g.depth });
    }
  }
  for (const id of d.smartGroupIds ?? []) {
    out.push({ scope: 'smart_group', scopeId: id, target: targetKey('smart_group', id), rank: RANK.smartGroup });
  }
  out.push({ scope: 'tenant', scopeId: null, target: targetKey('tenant', null), rank: RANK.tenant });
  return out;
}

/** Index of the assignments by target, built once for many devices. */
export function indexAssignments(assignments: ResolutionAssignment[]): Map<string, ResolutionAssignment[]> {
  const byTarget = new Map<string, ResolutionAssignment[]>();
  for (const a of assignments) {
    const k = targetKey(a.targetScope, a.targetScope === 'tenant' ? null : a.targetId);
    const list = byTarget.get(k);
    if (list) list.push(a); else byTarget.set(k, [a]);
  }
  return byTarget;
}

/** The resolution of one device. */
export function resolveDevice(input: ResolutionInput, d: ResolutionDevice, byTarget: Map<string, ResolutionAssignment[]>): DeviceResolution {
  const scopes = scopesOf(d, input.groupAncestors);
  const matched: Array<{ a: ResolutionAssignment; scope: SourceScope; scopeId: number | null; rank: number }> = [];
  for (const s of scopes) for (const a of byTarget.get(s.target) ?? []) matched.push({ a, scope: s.scope, scopeId: s.scopeId, rank: s.rank });
  // 2. Exclusion wins over inclusion, whatever the scope of either.
  const excluded = new Set(matched.filter((m) => m.a.mode === 'exclude').map((m) => resourceKey(m.a.resourceType, m.a.resourceTenantId, m.a.resourceId)));
  // 3. Contributions of the remaining inclusions.
  const byKey = new Map<string, Candidate[]>();
  for (const m of matched) {
    if (m.a.mode !== 'include') continue;
    const rk = resourceKey(m.a.resourceType, m.a.resourceTenantId, m.a.resourceId);
    if (excluded.has(rk)) continue;
    const res = input.resources.get(rk);
    if (!res) continue;
    const contributions = res.type === 'app' && res.app ? [appContributionOf(res, m.a)] : res.contributions;
    for (const c of contributions) {
      const cand: Candidate = { c, res, a: m.a, scope: m.scope, scopeId: m.scopeId, rank: m.rank };
      const list = byKey.get(c.settingKey);
      if (list) list.push(cand); else byKey.set(c.settingKey, [cand]);
    }
  }
  // 4 to 6. Winner, conflicts, removal, availability.
  const settings: ResolvedSetting[] = [];
  for (const [settingKey, list] of byKey) {
    list.sort(compareCandidates);
    const w = list[0];
    const conflict: SettingConflictEntry[] = [];
    for (const o of list.slice(1)) {
      if (o.rank !== w.rank || o.a.priority !== w.a.priority) break;
      // An app assigned 'required' and 'available' (P0-7 T3) at the same rank and priority: different value hashes
      // (options.install is in the value), a conflict like any other; the winner decides the mode. Intended.
      if (o.c.valueHash !== w.c.valueHash || o.c.removed !== w.c.removed) {
        conflict.push({ type: o.res.type, id: o.res.id, tenantId: o.res.tenantId, assignmentId: o.a.id, valueHash: o.c.valueHash });
      }
    }
    const artifactKey = w.c.artifactKey ?? (w.c.app ? appArtifactKey(w.c.app.identifier, appViaDeclaration(d, w.c.app)) : null);
    settings.push({
      settingKey,
      artifactKey,
      valueHash: w.c.valueHash,
      removed: w.c.removed,
      source: {
        type: w.res.type, id: w.res.id, tenantId: w.res.tenantId, versionId: w.res.versionId, assignmentId: w.a.id,
        scope: w.scope, scopeId: w.scopeId, rank: w.rank, priority: w.a.priority,
      },
      availability: w.c.removed ? { status: 'available' } : availabilityOf(input, d, w.c, w.res),
      conflict: conflict.length ? conflict : null,
      type: w.c.type,
      kind: w.c.kind,
      key: w.c.key,
      instance: w.c.instance,
      ...(w.c.value !== undefined && !w.c.removed ? { value: w.c.value } : {}),
      ...(w.c.companions?.length && !w.c.removed ? { companions: w.c.companions } : {}),
      ...(w.c.app ? { app: { storeId: w.c.app.storeId, ...(w.c.app.kind === 'enterprise'
        ? { kind: 'enterprise', appUuid: w.c.app.appUuid ?? '', version: w.c.app.version ?? null } : {}) } } : {}),
    });
  }
  settings.sort((x, y) => (x.settingKey < y.settingKey ? -1 : x.settingKey > y.settingKey ? 1 : 0));
  return { deviceId: d.id, settings };
}

const appContributionCache = new WeakMap<ResolutionAssignment, Contribution>();

/** An app's contribution for one assignment (its options are the value). */
function appContributionOf(res: ResolvedResource, a: ResolutionAssignment): Contribution {
  const hit = appContributionCache.get(a);
  if (hit) return hit;
  const c = res.app!.kind === 'apk' ? apkAppContribution({ id: res.id, tenantId: res.tenantId, identifier: res.app!.identifier })
    : res.app!.platformFamily === 'android' ? androidAppAssignmentContribution(res.app!.identifier, a.options ?? {})
      : appContribution(res.app!, a.options ?? {});
  appContributionCache.set(a, c);
  return c;
}

/** resolveDevices(input): the resolution of every device of the input (section 7.6). */
export function resolveDevices(input: ResolutionInput): ResolutionOutput {
  const byTarget = indexAssignments(input.assignments);
  return { tenantId: input.tenantId, devices: input.devices.map((d) => resolveDevice(input, d, byTarget)) };
}
