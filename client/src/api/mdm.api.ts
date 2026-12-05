import apiClient from './client';
import type {
  Assignment, AssignmentChange, AssignmentTargetScope, DeviceAppsMeta, DeviceAppView, DeviceCertificateView, DeviceConfigurationView, DeviceDetail,
  DeviceFacets, DeviceLocations, DeviceProfileView, DeviceSummary, EndUser, EndUserImportReport, EnrollmentEpisode, GuardOutcome,
  ImpactDevicesPage, MdmFleetPoint, MdmFleetSummary, Policy, PolicyConflict, PolicyContentV1, PolicyImpact,
  PolicyValidationIssue, PolicyVersion, SchemaEntry, SubmitOutcome, AppCatalogEntry, AppDetail, KnownVpnUuid,
  AppStoreSearchResult, AppVersionView, InternalAppUploadResult, AppConfigSpec, AppConfigIssue, SelfServiceCatalogItem,
  SelfServiceRequestView, JsonValue,
} from '@obligarth/shared';
import type { DEVICE_CONTACT_FILTERS, DeviceListSortKey } from '@obligarth/shared';
import type { AppleFormTypeDetail, AppleFormTypeSummary } from '@obligarth/shared';

// =============================================================================
// Console API of the MDM data model (/api/mdm, modele-donnees-mdm §10.6):
// device registry and inventory, fleet counters, policies, assignments, end
// users. The commands, the queue and the timeline of a device are the
// integration's (/api/apple, apple.api.ts).
// =============================================================================

interface ApiResponse<T> { data?: T; error?: string; code?: string }

export type ContactFilter = typeof DEVICE_CONTACT_FILTERS[number];
/** The sort keys of the list: the server's whitelist (shared). */
export type DeviceSortField = DeviceListSortKey;

/** The filters of GET /api/mdm/devices (lists are sent comma-separated). */
export interface DeviceListParams {
  platform?: string[];
  ownership?: string[];
  enrollmentState?: string[];
  contact?: ContactFilter[];
  compliance?: string[];
  config?: string[];
  osBelow?: string;
  supervised?: boolean;
  groupId?: number;
  includeSubgroups?: boolean;
  ungrouped?: boolean;
  /** The members of a dynamic group (P0-5 T4). */
  smartGroupId?: number;
  tags?: string[];
  endUserId?: number;
  /** The devices of a site (its uuid), or of none ('none'; lot P1-SITE). */
  siteId?: string;
  /** Only the devices whose lost mode is not off (sent as lostMode=true). */
  lostMode?: boolean;
  q?: string;
  /** The advanced filter: the JSON of a rule of the rule language (P0-5 §2), DEVICE_VIEW_LIMITS.ruleParamMaxChars at most. */
  rule?: string;
  /** A saved view (id or uuid) whose definition the server merges under these parameters (P0-5 §4.1). */
  viewId?: string;
  /** Master tenant only (global view): a subset of the tenants. */
  tenantIds?: number[];
  sortBy?: DeviceSortField;
  sortOrder?: 'asc' | 'desc';
  page?: number;
  pageSize?: number;
}

export interface DevicePage { items: DeviceSummary[]; total: number; page: number; pageSize: number }

/** Lists as comma-separated values; empty lists and undefined left out. */
function query(params: object | undefined): Record<string, string | number | boolean> {
  const out: Record<string, string | number | boolean> = {};
  for (const [k, v] of Object.entries(params ?? {})) {
    if (v === undefined || v === null || v === '') continue;
    if (Array.isArray(v)) { if (v.length) out[k] = v.join(','); } else out[k] = v as string | number | boolean;
  }
  return out;
}

/** A content hash the server accepts as expectedContentSha256 (64 hexadecimal digits), else undefined: a version
 *  read without one is saved without the comparison, as before. */
export function expectedSha(sha: string | null | undefined): string | undefined {
  return typeof sha === 'string' && /^[0-9a-fA-F]{64}$/.test(sha) ? sha : undefined;
}

/** What the operator may change on a device record (PATCH /api/mdm/devices/:id). */
export interface DevicePatch {
  displayName?: string | null;
  description?: string | null;
  tags?: string[];
  customFields?: Record<string, string>;
  purchaseDate?: string | null;
  warrantyExpiry?: string | null;
  warrantyVendor?: string | null;
  warrantyStatus?: 'active' | 'expired' | 'unknown' | null;
  expectedLifetimeYears?: number | null;
  lifecycleStatus?: 'active' | 'aging' | 'end_of_life' | 'retired' | 'unknown' | null;
}

export interface PolicyValidation { valid: boolean; issues: PolicyValidationIssue[]; conflicts: PolicyConflict[] }

/** The conversion of an imported profile into typed items (lot P0-2, tranche T9). Never a value. */
export interface RawProfileConversion {
  version: PolicyVersion;
  /** The payloads converted: their index in the profile, their type, the id of the new item. */
  converted: Array<{ index: number; type: string; itemId: string }>;
  /** The payloads kept in the raw profile, with their reason (a code of the conversion or of the validation). */
  kept: Array<{ index: number; type: string; reason: string }>;
}

/** A raw profile imported into the draft (POST /api/mdm/policies/:id/raw-profiles). */
export interface RawProfileImport {
  version: PolicyVersion;
  itemId: string;
  /** The file came inside a signed envelope whose signature verifies (removed at import: MDM-B5c-R8). */
  signed: boolean;
  /** The check of that signature; null when the file was not signed. 'unsupported': an algorithm not verified here. */
  signature?: { status: 'valid' | 'invalid' | 'unsupported'; trusted?: boolean;
    signer?: { subject: string; issuer: string; notAfter: string; sha256: string } } | null;
  /** Names of the keys whose values were moved to the vault. */
  movedSecrets: string[];
  /** Keys that look like secrets and stay in clear in the policy (no rule moved them: MDM-B5c-R9). Names only. */
  suspectKeys?: string[];
  payloadTypes: string[];
}

export interface SchemaCatalogView {
  release: { ref: string; commit: string; importedAt: string };
  types: Array<SchemaEntry & {
    descriptor: unknown; secretKeys: Record<string, unknown>; forbiddenOwnerships: string[]; enabled: boolean;
  }>;
}

/** The summary of the Apple catalog (lot P0-2): every type but the raw profile, without keys (the picker of the
 *  editor, the only catalog it reads when it opens). */
export interface AppleFormSummary {
  release: { ref: string; commit: string; importedAt: string };
  types: AppleFormTypeSummary[];
}

// The forms of the Apple types, kept for the session (the catalog is code: it changes only with a release, which
// reloads the console): the request of each type asked for, and the forms already received.
const formRequests = new Map<string, Promise<AppleFormTypeDetail>>();
const formsLoaded = new Map<string, AppleFormTypeDetail>();

/** The answer of a guarded write of the configuration: done (200), or waiting for a second approver (202). */
export type GuardedWrite = SubmitOutcome;

export const mdmApi = {
  // ── Devices ────────────────────────────────────────────────────────────────
  async listDevices(params?: DeviceListParams): Promise<DevicePage> {
    const res = await apiClient.get<ApiResponse<DevicePage>>('/mdm/devices', { params: query(params) });
    return res.data.data ?? { items: [], total: 0, page: 1, pageSize: 100 };
  },
  async facets(): Promise<DeviceFacets> {
    const res = await apiClient.get<ApiResponse<DeviceFacets>>('/mdm/devices/facets');
    return res.data.data ?? {
      platform: [], ownership: [], enrollmentState: [], complianceState: [], configState: [], osVersion: [], model: [], tag: [],
      lostMode: 0, contact: { never: 0, recent: 0, quiet: 0, stale: 0 },
      managed: { total: 0, platform: [], nonCompliant: 0, lostMode: 0, contact: { never: 0, recent: 0, quiet: 0, stale: 0 } },
    };
  },
  async exportDevices(format: 'csv' | 'xlsx' | 'pdf', params?: DeviceListParams): Promise<{ blob: Blob; filename: string }> {
    const res = await apiClient.get('/mdm/devices/export', { params: { ...query(params), format }, responseType: 'blob' });
    const cd = String(res.headers['content-disposition'] ?? '');
    const match = /filename="([^"]+)"/.exec(cd);
    return { blob: res.data as Blob, filename: match ? match[1] : `obligarth-devices.${format}` };
  },
  async getDevice(id: number): Promise<DeviceDetail> {
    const res = await apiClient.get<ApiResponse<DeviceDetail>>(`/mdm/devices/${id}`);
    return res.data.data!;
  },
  /** The last lost-mode positions (journaled); none for a personal device or without mdm:lost_mode (the reason says so). */
  async locations(deviceId: number, limit?: number): Promise<DeviceLocations> {
    const res = await apiClient.get<ApiResponse<DeviceLocations>>(`/mdm/devices/${deviceId}/locations`, { params: limit ? { limit } : undefined });
    return res.data.data ?? { available: false, unavailable: null, points: [], retentionDays: 0 };
  },
  /** `null`: the change makes the device enter or leave a dynamic group an assignment targets and waits for a second
   *  approver (202, P0-5 D11): nothing has changed yet. */
  async updateDevice(id: number, patch: DevicePatch): Promise<DeviceDetail | null> {
    const res = await apiClient.patch<ApiResponse<DeviceDetail>>(`/mdm/devices/${id}`, patch);
    return res.status === 202 ? null : res.data.data!;
  },
  /** `null`: the move waits for a second approver (202), nothing has moved yet (modele-donnees-mdm S12). */
  async setGroup(id: number, groupId: number | null): Promise<{ changed: boolean } | null> {
    const res = await apiClient.post<ApiResponse<{ changed: boolean }>>(`/mdm/devices/${id}/group`, { groupId });
    return res.status === 202 ? null : (res.data.data ?? { changed: false });
  },
  /** What moving devices into a group would change for them (the policies they inherit): nothing is written. */
  async previewSetGroup(deviceIds: number[], groupId: number | null): Promise<PolicyImpact> {
    const res = await apiClient.post<ApiResponse<{ outcome: string; impact: PolicyImpact }>>('/mdm/devices/batch/group', { deviceIds, groupId },
      { params: { dryRun: true } });
    return res.data.data!.impact;
  },
  /** The same preview for one device (from the global view too: the device's tenant). */
  async previewSetGroupOne(id: number, groupId: number | null): Promise<PolicyImpact> {
    const res = await apiClient.post<ApiResponse<{ outcome: string; impact: PolicyImpact }>>(`/mdm/devices/${id}/group`, { groupId },
      { params: { dryRun: true } });
    return res.data.data!.impact;
  },
  /** `null`: the move waits for a second approver (202), nothing has moved yet. */
  async batchSetGroup(deviceIds: number[], groupId: number | null): Promise<{ updated: number; changed: number } | null> {
    const res = await apiClient.post<ApiResponse<{ updated: number; changed: number }>>('/mdm/devices/batch/group', { deviceIds, groupId });
    return res.status === 202 ? null : (res.data.data ?? { updated: 0, changed: 0 });
  },
  async setEndUser(id: number, endUserId: number | null): Promise<void> {
    await apiClient.post(`/mdm/devices/${id}/end-user`, { endUserId });
  },
  /** `null`: the change waits for a second approver (202). */
  async changeOwnership(id: number, body: { to: 'corporate' | 'corporate_personal'; reason: string; ticket?: string | null }): Promise<unknown | null> {
    const res = await apiClient.post<ApiResponse<unknown>>(`/mdm/devices/${id}/ownership`, body);
    return res.status === 202 ? null : (res.data.data ?? {});
  },
  async deleteDevices(deviceIds: number[], body: { reason: string; ticket?: string; confirm: string }): Promise<GuardOutcome> {
    const res = await apiClient.delete<ApiResponse<GuardOutcome>>('/mdm/devices/batch', { data: { deviceIds, ...body } });
    return res.data.data!;
  },
  async enrollments(id: number): Promise<EnrollmentEpisode[]> {
    const res = await apiClient.get<ApiResponse<EnrollmentEpisode[]>>(`/mdm/devices/${id}/enrollments`);
    return res.data.data ?? [];
  },
  /** The apps of a device's inventory, and when its channel last collected them (meta). */
  async apps(id: number): Promise<{ apps: DeviceAppView[]; collectedAt: string | null }> {
    const res = await apiClient.get<ApiResponse<DeviceAppView[]> & { meta?: DeviceAppsMeta }>(`/mdm/devices/${id}/apps`);
    return { apps: res.data.data ?? [], collectedAt: res.data.meta?.collectedAt ?? null };
  },
  async profiles(id: number): Promise<DeviceProfileView[]> {
    const res = await apiClient.get<ApiResponse<DeviceProfileView[]>>(`/mdm/devices/${id}/profiles`);
    return res.data.data ?? [];
  },
  async certificates(id: number): Promise<DeviceCertificateView[]> {
    const res = await apiClient.get<ApiResponse<DeviceCertificateView[]>>(`/mdm/devices/${id}/certificates`);
    return res.data.data ?? [];
  },
  async configuration(id: number): Promise<DeviceConfigurationView> {
    const res = await apiClient.get<ApiResponse<DeviceConfigurationView>>(`/mdm/devices/${id}/configuration`);
    return res.data.data!;
  },
  /** Which tenant a device lives in, when the caller has access to it (deep links); null otherwise. */
  async locate(deviceId: number): Promise<{ deviceId: number; label: string; tenantId: number; tenantName: string; currentTenantId: number | null } | null> {
    try {
      const res = await apiClient.get<ApiResponse<{ deviceId: number; label: string; tenantId: number; tenantName: string; currentTenantId: number | null }>>(`/tenants/locate-device/${deviceId}`);
      return res.data.data ?? null;
    } catch {
      return null;
    }
  },

  // ── Fleet (dashboard) ──────────────────────────────────────────────────────
  async fleetSummary(): Promise<MdmFleetSummary> {
    const res = await apiClient.get<ApiResponse<MdmFleetSummary>>('/mdm/fleet/summary');
    return res.data.data!;
  },
  async fleetTimeseries(days = 14): Promise<MdmFleetPoint[]> {
    const res = await apiClient.get<ApiResponse<MdmFleetPoint[]>>('/mdm/fleet/timeseries', { params: { days } });
    return res.data.data ?? [];
  },
  async fleetHourly(hours = 24): Promise<MdmFleetPoint[]> {
    const res = await apiClient.get<ApiResponse<MdmFleetPoint[]>>('/mdm/fleet/hourly', { params: { hours } });
    return res.data.data ?? [];
  },

  // ── Policies ───────────────────────────────────────────────────────────────
  async listPolicies(params?: { state?: string; category?: string; q?: string }): Promise<Policy[]> {
    const res = await apiClient.get<ApiResponse<Policy[]>>('/mdm/policies', { params: query(params) });
    return res.data.data ?? [];
  },
  async createPolicy(body: { name: string; description?: string | null; category?: string; copyFrom?: number | null }): Promise<{ policy: Policy; version: PolicyVersion }> {
    const res = await apiClient.post<ApiResponse<{ policy: Policy; version: PolicyVersion }>>('/mdm/policies', body);
    return res.data.data!;
  },
  async getPolicy(id: number): Promise<Policy> {
    const res = await apiClient.get<ApiResponse<Policy>>(`/mdm/policies/${id}`);
    return res.data.data!;
  },
  async updatePolicy(id: number, body: { name?: string; description?: string | null; category?: string }): Promise<Policy> {
    const res = await apiClient.patch<ApiResponse<Policy>>(`/mdm/policies/${id}`, body);
    return res.data.data!;
  },
  async archivePolicy(id: number): Promise<Policy> {
    const res = await apiClient.post<ApiResponse<Policy>>(`/mdm/policies/${id}/archive`);
    return res.data.data!;
  },
  /** The versions of a policy, without their content. */
  async listVersions(id: number): Promise<Array<Omit<PolicyVersion, 'content'>>> {
    const res = await apiClient.get<ApiResponse<Array<Omit<PolicyVersion, 'content'>>>>(`/mdm/policies/${id}/versions`);
    return res.data.data ?? [];
  },
  async getVersion(id: number, version: number): Promise<PolicyVersion> {
    const res = await apiClient.get<ApiResponse<PolicyVersion>>(`/mdm/policies/${id}/versions/${version}`);
    return res.data.data!;
  },
  async newVersion(id: number, from?: number): Promise<PolicyVersion> {
    const res = await apiClient.post<ApiResponse<PolicyVersion>>(`/mdm/policies/${id}/versions`, from ? { from } : {});
    return res.data.data!;
  },
  /** `expectedContentSha256`: the contentSha256 of the draft as the editor read it (optimistic concurrency, review
   *  F070): a draft saved elsewhere meanwhile answers 409 policyVersionChanged and nothing is written. */
  async saveDraft(id: number, version: number, content: PolicyContentV1, changeNote?: string | null, expectedContentSha256?: string): Promise<PolicyVersion> {
    const expected = expectedSha(expectedContentSha256);
    const res = await apiClient.put<ApiResponse<PolicyVersion>>(`/mdm/policies/${id}/versions/${version}`,
      { content, changeNote: changeNote ?? null, ...(expected ? { expectedContentSha256: expected } : {}) });
    return res.data.data!;
  },
  async discardVersion(id: number, version: number): Promise<void> {
    await apiClient.delete(`/mdm/policies/${id}/versions/${version}`);
  },
  async validateVersion(id: number, version: number): Promise<PolicyValidation> {
    const res = await apiClient.post<ApiResponse<PolicyValidation>>(`/mdm/policies/${id}/versions/${version}/validate`);
    return res.data.data ?? { valid: false, issues: [], conflicts: [] };
  },
  async versionImpact(id: number, version: number): Promise<PolicyImpact> {
    const res = await apiClient.post<ApiResponse<PolicyImpact>>(`/mdm/policies/${id}/versions/${version}/impact`);
    return res.data.data!;
  },
  /** Publication: done (a second factor may have been asked by the interceptor), or waiting for a second approver. */
  /** `expectedContentSha256`: the content the console showed and previewed; a draft saved meanwhile answers 409
   *  policyVersionChanged (nothing published). */
  async submitVersion(id: number, version: number, expectedContentSha256?: string): Promise<SubmitOutcome> {
    const expected = expectedSha(expectedContentSha256);
    const res = await apiClient.post<ApiResponse<SubmitOutcome>>(`/mdm/policies/${id}/versions/${version}/submit`,
      expected ? { expectedContentSha256: expected } : undefined);
    return res.data.data!;
  },
  /** Converts a raw.profile item of the draft into typed items (lot P0-2, tranche T9): what converted, what stayed raw. */
  async convertRawProfile(id: number, version: number, itemId: string, expectedContentSha256?: string): Promise<RawProfileConversion> {
    const expected = expectedSha(expectedContentSha256);
    const res = await apiClient.post<ApiResponse<RawProfileConversion>>(`/mdm/policies/${id}/versions/${version}/items/${encodeURIComponent(itemId)}/convert`,
      expected ? { expectedContentSha256: expected } : undefined);
    return res.data.data!;
  },
  async importRawProfile(id: number, file: File): Promise<RawProfileImport> {
    const form = new FormData();
    form.append('file', file);
    const res = await apiClient.post<ApiResponse<RawProfileImport>>(`/mdm/policies/${id}/raw-profiles`, form);
    return res.data.data!;
  },

  // ── Assignments ────────────────────────────────────────────────────────────
  async listAssignments(params: { resourceType?: 'policy' | 'app'; resourceId?: number; targetScope?: AssignmentTargetScope; targetId?: number }): Promise<Assignment[]> {
    const res = await apiClient.get<ApiResponse<Assignment[]>>('/mdm/assignments', { params: query(params) });
    return res.data.data ?? [];
  },
  /** The preview of a batch of changes (nothing written). */
  async previewAssignments(changes: AssignmentChange[]): Promise<PolicyImpact> {
    const res = await apiClient.post<ApiResponse<SubmitOutcome>>('/mdm/assignments/changes', { changes }, { params: { dryRun: true } });
    return res.data.data!.impact;
  },
  /** The preview of a batch with its non-blocking warnings (vpnUuidUnknown: lot P0-2, tranche T7). */
  async previewAssignmentsOutcome(changes: AssignmentChange[]): Promise<SubmitOutcome> {
    const res = await apiClient.post<ApiResponse<SubmitOutcome>>('/mdm/assignments/changes', { changes }, { params: { dryRun: true } });
    return res.data.data!;
  },
  /** The per-app VPNs the tenant's policies define (VPNUUID of their applayer payloads, published or open drafts). */
  async vpnUuids(): Promise<KnownVpnUuid[]> {
    const res = await apiClient.get<ApiResponse<KnownVpnUuid[]>>('/mdm/policies/vpn-uuids');
    return res.data.data ?? [];
  },
  async changeAssignments(changes: AssignmentChange[]): Promise<SubmitOutcome> {
    const res = await apiClient.post<ApiResponse<SubmitOutcome>>('/mdm/assignments/changes', { changes });
    return res.data.data!;
  },

  // ── Catalog of apps (lot C4) ───────────────────────────────────────────────
  async listApps(params?: { archived?: boolean; q?: string }): Promise<AppCatalogEntry[]> {
    const res = await apiClient.get<ApiResponse<AppCatalogEntry[]>>('/mdm/apps', { params: query({ archived: params?.archived ? 1 : undefined, q: params?.q }) });
    return res.data.data ?? [];
  },
  async getApp(id: number): Promise<AppDetail> {
    const res = await apiClient.get<ApiResponse<AppDetail>>(`/mdm/apps/${id}`);
    return res.data.data!;
  },
  /** identifier and name may be left out when the App Store lookup of storeId answers (P0-7: the server fills them). */
  async createApp(body: { kind: 'app_store' | 'custom'; storeId: string; identifier?: string; name?: string; publisher?: string | null; iconUrl?: string | null }): Promise<AppCatalogEntry> {
    const res = await apiClient.post<ApiResponse<AppCatalogEntry>>('/mdm/apps', body);
    return res.data.data!;
  },
  async updateApp(id: number, body: { name?: string; publisher?: string | null; iconUrl?: string | null; minimumOsVersion?: string | null }): Promise<AppCatalogEntry> {
    const res = await apiClient.patch<ApiResponse<AppCatalogEntry>>(`/mdm/apps/${id}`, body);
    return res.data.data!;
  },
  async archiveApp(id: number): Promise<AppCatalogEntry> {
    const res = await apiClient.post<ApiResponse<AppCatalogEntry>>(`/mdm/apps/${id}/archive`);
    return res.data.data!;
  },

  // ── App Store search (P0-7 T2) ─────────────────────────────────────────────
  /** 503 storeSearchUnavailable (provider off), 503 storeSearchBusy (Retry-After), 502 storeSearchFailed. */
  async searchAppStore(term: string, platform: 'ios' | 'ipados', country?: string): Promise<AppStoreSearchResult[]> {
    const res = await apiClient.get<ApiResponse<AppStoreSearchResult[]>>('/mdm/app-store/search', { params: query({ term, platform, country }) });
    return res.data.data ?? [];
  },
  async lookupAppStore(ref: { storeId: string } | { bundleId: string }, country?: string): Promise<AppStoreSearchResult[]> {
    const res = await apiClient.get<ApiResponse<AppStoreSearchResult[]>>('/mdm/app-store/lookup', { params: query({ ...ref, country }) });
    return res.data.data ?? [];
  },

  // ── Internal apps (P0-7 T5, T8) ────────────────────────────────────────────
  /** The first step of the two-step upload: the raw IPA as application/octet-stream, read and checked by the server
   *  (413 payloadTooLarge, 422 with the code of the refusal). `onProgress` receives the fraction sent (0 to 1). */
  async uploadInternalApp(file: File | Blob, onProgress?: (fraction: number) => void, signal?: AbortSignal): Promise<InternalAppUploadResult> {
    const res = await apiClient.post<ApiResponse<InternalAppUploadResult>>('/mdm/apps/internal/upload', file, {
      headers: { 'Content-Type': 'application/octet-stream' },
      timeout: 60 * 60_000,
      signal,
      onUploadProgress: (e) => { if (onProgress && e.total) onProgress(Math.min(1, e.loaded / e.total)); },
    });
    return res.data.data!;
  },
  /** The second step: the version 'uploaded' of an IPA ({sha256}) or of a confirmed APK package ({legacyPackageId}). */
  async createInternalApp(body: { sha256: string; appId?: number } | { legacyPackageId: string; appId?: number }): Promise<InternalAppCreated> {
    const res = await apiClient.post<ApiResponse<InternalAppCreated>>('/mdm/apps/internal', body);
    return res.data.data!;
  },
  async listAppVersions(appId: number): Promise<AppVersionView[]> {
    const res = await apiClient.get<ApiResponse<AppVersionView[]>>(`/mdm/apps/${appId}/versions`);
    return res.data.data ?? [];
  },
  /** Publication: done (the second factor asked by the interceptor), or `null` when a second approver is required
   *  (202): nothing is published yet. */
  async publishVersion(appId: number, versionId: number): Promise<AppVersionView | null> {
    const res = await apiClient.post<ApiResponse<AppVersionView>>(`/mdm/apps/${appId}/versions/${versionId}/publish`, {});
    return res.status === 202 ? null : res.data.data!;
  },
  /** No new delivery of the version; nothing is uninstalled. */
  async withdrawVersion(appId: number, versionId: number): Promise<AppVersionView> {
    const res = await apiClient.post<ApiResponse<AppVersionView>>(`/mdm/apps/${appId}/versions/${versionId}/withdraw`, {});
    return res.data.data!;
  },

  // ── AppConfig (P0-7 T7) ────────────────────────────────────────────────────
  async getConfigSpec(appId: number): Promise<StoredConfigSpec | null> {
    const res = await apiClient.get<ApiResponse<StoredConfigSpec | null>>(`/mdm/apps/${appId}/config-spec`);
    return res.data.data ?? null;
  },
  /** An AppConfig XML file (strict reader on the server: 422 appConfigSpecInvalid, 422 appConfigBundleMismatch). */
  async putConfigSpec(appId: number, xmlText: string): Promise<ImportedConfigSpec> {
    const res = await apiClient.put<ApiResponse<ImportedConfigSpec>>(`/mdm/apps/${appId}/config-spec`, xmlText,
      { headers: { 'Content-Type': 'application/xml' }, transformRequest: [(d) => d] });
    return res.data.data!;
  },
  async deleteConfigSpec(appId: number): Promise<void> {
    await apiClient.delete(`/mdm/apps/${appId}/config-spec`);
  },
  async validateAppConfig(appId: number, config?: Record<string, JsonValue>): Promise<{ issues: AppConfigIssue[]; hasSpec: boolean }> {
    const res = await apiClient.post<ApiResponse<{ issues: AppConfigIssue[]; hasSpec: boolean }>>(`/mdm/apps/${appId}/config/validate`, config ? { config } : {});
    return res.data.data ?? { issues: [], hasSpec: false };
  },
  /** A property list (XML text, or the bytes of a binary one) read as a managed configuration: nothing stored. */
  async importPlist(input: string | ArrayBuffer | Blob): Promise<{ config: Record<string, JsonValue>; suspectSecrets: string[] }> {
    const binary = typeof input !== 'string';
    const res = await apiClient.post<ApiResponse<{ config: Record<string, JsonValue>; suspectSecrets: string[] }>>('/mdm/app-config/plist-import', input, {
      headers: { 'Content-Type': binary ? 'application/octet-stream' : 'application/xml' }, transformRequest: [(d) => d],
    });
    return res.data.data!;
  },

  // ── Self-service (P0-7 T4) ─────────────────────────────────────────────────
  async listSelfService(deviceId: number): Promise<SelfServiceCatalogItem[]> {
    const res = await apiClient.get<ApiResponse<SelfServiceCatalogItem[]>>(`/mdm/devices/${deviceId}/self-service`);
    return res.data.data ?? [];
  },
  /** `shared`: an app of the master's library (appTenantId = 1). Idempotent: an active request comes back. */
  async requestSelfService(deviceId: number, appId: number, shared = false): Promise<SelfServiceRequestView> {
    const res = await apiClient.post<ApiResponse<SelfServiceRequestView>>(`/mdm/devices/${deviceId}/self-service/${appId}/install`, {},
      { params: shared ? { appTenantId: 1 } : undefined, headers: { 'Idempotency-Key': newIdempotencyKey() } });
    return res.data.data!;
  },
  async cancelSelfService(deviceId: number, appId: number, shared = false): Promise<SelfServiceRequestView> {
    const res = await apiClient.delete<ApiResponse<SelfServiceRequestView>>(`/mdm/devices/${deviceId}/self-service/${appId}/install`,
      { params: shared ? { appTenantId: 1 } : undefined });
    return res.data.data!;
  },

  // ── Schema and previews ────────────────────────────────────────────────────
  async schema(type?: string): Promise<SchemaCatalogView> {
    const res = await apiClient.get<ApiResponse<SchemaCatalogView>>('/mdm/schema/apple', { params: query({ type }) });
    return res.data.data!;
  },
  /** The summary of the Apple catalog: the types without their keys. */
  async schemaSummary(): Promise<AppleFormSummary> {
    const res = await apiClient.get<ApiResponse<AppleFormSummary>>('/mdm/schema/apple', { params: { summary: '1' } });
    return res.data.data ?? { release: { ref: '', commit: '', importedAt: '' }, types: [] };
  },
  /** The form of an Apple type, asked for once per type (a failed request is asked again by the next call). */
  schemaForm(type: string): Promise<AppleFormTypeDetail> {
    const pending = formRequests.get(type);
    if (pending) return pending;
    const request = apiClient.get<ApiResponse<AppleFormTypeDetail>>(`/mdm/schema/apple/${encodeURIComponent(type)}/form`)
      .then((res) => {
        const detail = res.data.data;
        if (!detail) throw new Error('Unknown type');
        formsLoaded.set(type, detail);
        return detail;
      });
    formRequests.set(type, request);
    request.catch(() => { formRequests.delete(type); });
    return request;
  },
  /** The form of a type already received (no request), else undefined. */
  schemaFormLoaded(type: string): AppleFormTypeDetail | undefined {
    return formsLoaded.get(type);
  },
  async impactDevices(token: string, page = 1, pageSize = 100): Promise<ImpactDevicesPage> {
    const res = await apiClient.get<ApiResponse<ImpactDevicesPage>>(`/mdm/impact/${encodeURIComponent(token)}/devices`, { params: { page, pageSize } });
    return res.data.data ?? { total: 0, page, pageSize, devices: [] };
  },

  // ── End users ──────────────────────────────────────────────────────────────
  async listEndUsers(params?: { status?: 'active' | 'departed'; q?: string; page?: number; pageSize?: number }): Promise<{ items: EndUser[]; total: number; page: number; pageSize: number }> {
    const res = await apiClient.get<ApiResponse<{ items: EndUser[]; total: number; page: number; pageSize: number }>>('/mdm/end-users', { params: query(params) });
    return res.data.data ?? { items: [], total: 0, page: 1, pageSize: 100 };
  },
  async createEndUser(body: EndUserFields): Promise<EndUser> {
    const res = await apiClient.post<ApiResponse<EndUser>>('/mdm/end-users', body);
    return res.data.data!;
  },
  async updateEndUser(id: number, body: EndUserFields): Promise<EndUser> {
    const res = await apiClient.patch<ApiResponse<EndUser>>(`/mdm/end-users/${id}`, body);
    return res.data.data!;
  },
  async departEndUser(id: number): Promise<EndUser> {
    const res = await apiClient.post<ApiResponse<EndUser>>(`/mdm/end-users/${id}/depart`);
    return res.data.data!;
  },
  /** CSV with the columns of the import (email, display_name, managed_apple_account, external_id, upn, entra_object_id). */
  async exportEndUsers(params?: { status?: 'active' | 'departed' }): Promise<{ blob: Blob; filename: string }> {
    const res = await apiClient.get('/mdm/end-users/export', { params: query(params), responseType: 'blob' });
    const cd = String(res.headers['content-disposition'] ?? '');
    const match = /filename="([^"]+)"/.exec(cd);
    return { blob: res.data as Blob, filename: match ? match[1] : 'obligarth-end-users.csv' };
  },
  async importEndUsers(csv: string): Promise<EndUserImportReport> {
    const res = await apiClient.post<ApiResponse<EndUserImportReport>>('/mdm/end-users/import', { csv });
    return res.data.data!;
  },
};

/** The AppConfig specification of an app (GET /api/mdm/apps/:id/config-spec). */
export interface StoredConfigSpec {
  spec: AppConfigSpec;
  source: 'appconfig_xml' | 'manual';
  rawSha256: string | null;
  updatedAt: string;
}

/** A specification just imported: what the reader skipped (codes only), and whether one was replaced. */
export interface ImportedConfigSpec extends StoredConfigSpec {
  warnings: Array<{ code: string; key?: string }>;
  replaced: boolean;
}

/** POST /api/mdm/apps/internal: the app (created or reused) and its new version 'uploaded'. */
export interface InternalAppCreated { app: AppCatalogEntry; version: AppVersionView; appCreated: boolean }

/** An Idempotency-Key for a request the user may send twice (a double tap). */
function newIdempotencyKey(): string {
  try { return crypto.randomUUID(); } catch { return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 14)}`; }
}

export interface EndUserFields {
  email?: string | null;
  displayName?: string | null;
  managedAppleAccount?: string | null;
  externalId?: string | null;
  upn?: string | null;
  entraObjectId?: string | null;
}

/** The enrollment states of a device under management (every state but 'unenrolled'). */
export const MANAGED_STATES = ['enrolling', 'awaiting_configuration', 'enrolled', 'unenrolling'] as const;

/**
 * Every device under management the caller sees, by pages of 1 000 (pickers: maintenance scopes, reports,
 * team scopes). Bounded by `max`: a picker is not the place to browse a larger fleet (its search narrows it).
 */
export async function listManagedDevices(max = 5000): Promise<DeviceSummary[]> {
  const out: DeviceSummary[] = [];
  for (let page = 1; out.length < max; page += 1) {
    const r = await mdmApi.listDevices({ enrollmentState: [...MANAGED_STATES], sortBy: 'name', page, pageSize: 1000 });
    out.push(...r.items);
    if (r.items.length === 0 || out.length >= r.total) break;
  }
  return out.slice(0, max);
}
