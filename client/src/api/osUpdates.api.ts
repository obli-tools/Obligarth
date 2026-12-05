import apiClient from './client';
import type {
  OsAdoptionHistoryResult, OsAdoptionLive, OsCampaign, OsCampaignDevice, OsCampaignDeviceState, OsCampaignDraftInput,
  OsCampaignPreview, OsCampaignSummary, OsCatalogState, OsFamily, OsRelease,
} from '@obligarth/shared';

// The OS update campaigns of P0-8 (spec §4): the GDMF catalog, the adoption, and the campaigns with their rings.
// Reading is open to any member; writing needs mdm.updates.manage; the catalog import is for platform administrators.

interface ApiResponse<T> { data?: T; error?: string; }

export type OsAdoptionPlatform = 'ios' | 'ipados' | 'macos' | 'tvos' | 'visionos' | 'android';

/** GET /os-releases: the releases of a family and the state of the synchronization. */
export interface OsReleasesResult { family: OsFamily; releases: OsRelease[]; state: OsCatalogState }

/** POST /os-releases/import: what the file changed, and the new state of the synchronization. */
export interface OsCatalogImportResult {
  groups: number; upserted: number; withdrawn: number; restored: number; rejected: number;
  counts: Record<string, number>; state: OsCatalogState;
}

/** A launch or a ring start: done (the campaign), or sent to a second approver (202). A step-up is handled by the
 *  client interceptor (the request is replayed with the proof). */
export type OsCampaignActionResult =
  | { pendingApproval: false; campaign: OsCampaign }
  | { pendingApproval: true; approvalId: number };

export interface OsCampaignDeviceLine extends OsCampaignDevice {
  serialNumber: string | null; model: string | null; osVersion: string | null;
}
export type OsCampaignDeviceSort = 'ring' | 'device' | 'state' | 'reason' | 'deadline' | 'last_status';
export interface OsCampaignDeviceFilter {
  ring?: number; state?: OsCampaignDeviceState; reason?: string; page?: number; sort?: OsCampaignDeviceSort; dir?: 'asc' | 'desc';
}
/** A dynamic group, as a ring target (its id and name only). */
export interface OsSmartGroupOption { id: number; name: string }
export interface OsCampaignDevicePage { devices: OsCampaignDeviceLine[]; total: number; page: number; pageSize: number }

const base = '/mdm/os-updates/campaigns';
const enc = encodeURIComponent;

function actionResult(res: { status: number; data: ApiResponse<unknown> }): OsCampaignActionResult {
  if (res.status === 202) {
    const d = res.data.data as { approvalId: number };
    return { pendingApproval: true, approvalId: d.approvalId };
  }
  return { pendingApproval: false, campaign: res.data.data as OsCampaign };
}

export const osUpdatesApi = {
  // ── Catalog ────────────────────────────────────────────────────────────────
  async releases(family: OsFamily = 'iOS', includeWithdrawn = false): Promise<OsReleasesResult> {
    const res = await apiClient.get<ApiResponse<OsReleasesResult>>('/mdm/os-releases', {
      params: { family, ...(includeWithdrawn ? { includeWithdrawn: '1' } : {}) },
    });
    return res.data.data!;
  },

  /** Platform administrators only: a GDMF file (JSON) replaces the catalog as a synchronization would. */
  async importCatalog(file: Blob): Promise<OsCatalogImportResult> {
    const res = await apiClient.post<ApiResponse<OsCatalogImportResult>>('/mdm/os-releases/import', file, {
      headers: { 'Content-Type': 'application/octet-stream' },
    });
    return res.data.data!;
  },

  // ── Adoption ───────────────────────────────────────────────────────────────
  async adoption(params: { platform?: OsAdoptionPlatform; groupId?: number | null } = {}): Promise<OsAdoptionLive> {
    const res = await apiClient.get<ApiResponse<OsAdoptionLive>>('/mdm/os-updates/adoption', {
      params: { ...(params.platform ? { platform: params.platform } : {}), ...(params.groupId ? { groupId: params.groupId } : {}) },
    });
    return res.data.data!;
  },

  async history(days = 90): Promise<OsAdoptionHistoryResult> {
    const res = await apiClient.get<ApiResponse<OsAdoptionHistoryResult>>('/mdm/os-updates/adoption/history', { params: { days } });
    return res.data.data!;
  },

  // ── Campaigns ──────────────────────────────────────────────────────────────
  async list(): Promise<OsCampaignSummary[]> {
    const res = await apiClient.get<ApiResponse<OsCampaignSummary[]>>(base);
    return res.data.data!;
  },

  async get(uuid: string): Promise<OsCampaign> {
    const res = await apiClient.get<ApiResponse<OsCampaign>>(`${base}/${enc(uuid)}`);
    return res.data.data!;
  },

  async create(input: OsCampaignDraftInput & { name: string; targetVersion: string }): Promise<OsCampaign> {
    const res = await apiClient.post<ApiResponse<OsCampaign>>(base, input);
    return res.data.data!;
  },

  async update(uuid: string, patch: OsCampaignDraftInput): Promise<OsCampaign> {
    const res = await apiClient.patch<ApiResponse<OsCampaign>>(`${base}/${enc(uuid)}`, patch);
    return res.data.data!;
  },

  async remove(uuid: string): Promise<void> {
    await apiClient.delete(`${base}/${enc(uuid)}`);
  },

  async preview(uuid: string): Promise<OsCampaignPreview> {
    const res = await apiClient.post<ApiResponse<OsCampaignPreview>>(`${base}/${enc(uuid)}/preview`, {});
    return res.data.data!;
  },

  async launch(uuid: string): Promise<OsCampaignActionResult> {
    return actionResult(await apiClient.post<ApiResponse<unknown>>(`${base}/${enc(uuid)}/launch`, {}));
  },

  async startRing(uuid: string, position: number): Promise<OsCampaignActionResult> {
    return actionResult(await apiClient.post<ApiResponse<unknown>>(`${base}/${enc(uuid)}/rings/${position}/start`, {}));
  },

  async pause(uuid: string): Promise<OsCampaign> {
    const res = await apiClient.post<ApiResponse<OsCampaign>>(`${base}/${enc(uuid)}/pause`, {});
    return res.data.data!;
  },

  async resume(uuid: string): Promise<OsCampaign> {
    const res = await apiClient.post<ApiResponse<OsCampaign>>(`${base}/${enc(uuid)}/resume`, {});
    return res.data.data!;
  },

  /** Emergency stop: the declarations are withdrawn and the campaign is paused. */
  async halt(uuid: string): Promise<OsCampaign> {
    const res = await apiClient.post<ApiResponse<OsCampaign>>(`${base}/${enc(uuid)}/halt`, {});
    return res.data.data!;
  },

  async cancel(uuid: string): Promise<OsCampaign> {
    const res = await apiClient.post<ApiResponse<OsCampaign>>(`${base}/${enc(uuid)}/cancel`, {});
    return res.data.data!;
  },

  async exclude(uuid: string, deviceId: number): Promise<OsCampaign> {
    const res = await apiClient.post<ApiResponse<OsCampaign>>(`${base}/${enc(uuid)}/devices/${deviceId}/exclude`, {});
    return res.data.data!;
  },

  async devices(uuid: string, filter: OsCampaignDeviceFilter = {}): Promise<OsCampaignDevicePage> {
    const res = await apiClient.get<ApiResponse<OsCampaignDevicePage>>(`${base}/${enc(uuid)}/devices`, { params: filter });
    return res.data.data!;
  },

  /** The dynamic groups of the tenant, for the targets of a ring. */
  async smartGroups(): Promise<OsSmartGroupOption[]> {
    const res = await apiClient.get<ApiResponse<Array<{ id: number; name: string }>>>('/mdm/smart-groups');
    return (res.data.data ?? []).map((g) => ({ id: Number(g.id), name: String(g.name) }));
  },

  /** The URL of the CSV export (same origin: the session cookie goes with it). */
  exportCsvUrl(uuid: string): string {
    return `/api${base}/${enc(uuid)}/export.csv`;
  },
};
