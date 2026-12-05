import apiClient from './client';
import type {
  CredentialIssuanceState, CredentialIssuanceView, CredentialRevokeInput, CredentialTemplateCreateInput, CredentialTemplateUpdateInput,
  CredentialTemplateView, GuardOutcome, PkiConnectorCreateInput, PkiConnectorUpdateInput, PkiConnectorView,
} from '@obligarth/shared';
import { SocketEvents } from '@obligarth/shared';
import { registerSocketListener } from '@/socket/socketListeners';

// Dynamic certificates (P0-3 §4.3, §6): the certificate authorities of the tenant (connectors), the certificate
// templates and the issued device certificates, at /api/mdm/pki. Reading needs settings or mdm.certificates.manage,
// writing mdm.certificates.manage. A secret of a connector is written once and never read back (hasSecret). A rotation
// or the retirement of an active internal CA may become an approval request (202 pending_approval); a revocation goes
// through the guarded action mdm.revoke_credentials. A step-up is handled by the client's interceptor.

interface ApiResponse<T> { data?: T; error?: string }

export interface PkiDownload { blob: Blob; filename: string }
export type PkiPendingApproval = { approvalId: number; status: 'pending_approval' };

export const isPkiPendingApproval = (v: unknown): v is PkiPendingApproval =>
  !!v && typeof v === 'object' && (v as { status?: unknown }).status === 'pending_approval';

export interface PkiConnectorTestResult { ok: boolean; code: string | null; connector: PkiConnectorView }
export interface PkiConnectorRetired { id: string; state: 'retired'; revokedCertificates: number }

export interface IssuanceFilter {
  templateId?: string;
  state?: CredentialIssuanceState;
  deviceId?: number;
  cursor?: string;
  limit?: number;
}
export interface IssuancePage { items: CredentialIssuanceView[]; nextCursor: string | null }

function filenameOf(disposition: unknown, fallback: string): string {
  const m = /filename="([^"]+)"/.exec(String(disposition ?? ''));
  return m ? m[1] : fallback;
}

async function download(path: string, fallback: string, params?: Record<string, unknown>): Promise<PkiDownload> {
  const res = await apiClient.get(path, { responseType: 'blob', params });
  return { blob: res.data as Blob, filename: filenameOf(res.headers?.['content-disposition'], fallback) };
}

const base = '/mdm/pki';
const cleanFilter = (f: IssuanceFilter): Record<string, string | number> => {
  const out: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(f)) if (v !== undefined && v !== null && v !== '') out[k] = v as string | number;
  return out;
};

export const pkiApi = {
  // ── Connectors ──────────────────────────────────────────────────────────────
  async connectors(): Promise<PkiConnectorView[]> {
    const res = await apiClient.get<ApiResponse<PkiConnectorView[]>>(`${base}/connectors`);
    return res.data.data ?? [];
  },
  async createConnector(input: PkiConnectorCreateInput): Promise<PkiConnectorView> {
    const res = await apiClient.post<ApiResponse<PkiConnectorView>>(`${base}/connectors`, input);
    return res.data.data!;
  },
  async updateConnector(id: string, input: PkiConnectorUpdateInput): Promise<PkiConnectorView> {
    const res = await apiClient.patch<ApiResponse<PkiConnectorView>>(`${base}/connectors/${id}`, input);
    return res.data.data!;
  },
  async testConnector(id: string): Promise<PkiConnectorTestResult> {
    const res = await apiClient.post<ApiResponse<PkiConnectorTestResult>>(`${base}/connectors/${id}/test`);
    return res.data.data!;
  },
  /** Rotation of an internal CA: done, or an approval request (202). */
  async rotateConnector(id: string): Promise<unknown | PkiPendingApproval> {
    const res = await apiClient.post<ApiResponse<unknown>>(`${base}/connectors/${id}/rotate`);
    return res.data.data;
  },
  async retireConnector(id: string): Promise<PkiConnectorRetired | PkiPendingApproval> {
    const res = await apiClient.delete<ApiResponse<PkiConnectorRetired | PkiPendingApproval>>(`${base}/connectors/${id}`);
    return res.data.data!;
  },
  caPem: (id: string): Promise<PkiDownload> => download(`${base}/connectors/${id}/ca.pem`, 'ca.pem'),
  crl: (id: string): Promise<PkiDownload> => download(`${base}/connectors/${id}/crl`, 'ca.crl'),

  // ── Templates ───────────────────────────────────────────────────────────────
  async templates(): Promise<CredentialTemplateView[]> {
    const res = await apiClient.get<ApiResponse<CredentialTemplateView[]>>(`${base}/templates`);
    return res.data.data ?? [];
  },
  async createTemplate(input: CredentialTemplateCreateInput): Promise<CredentialTemplateView> {
    const res = await apiClient.post<ApiResponse<CredentialTemplateView>>(`${base}/templates`, input);
    return res.data.data!;
  },
  async updateTemplate(id: string, input: CredentialTemplateUpdateInput): Promise<CredentialTemplateView> {
    const res = await apiClient.patch<ApiResponse<CredentialTemplateView>>(`${base}/templates/${id}`, input);
    return res.data.data!;
  },
  async retireTemplate(id: string): Promise<void> {
    await apiClient.delete(`${base}/templates/${id}`);
  },

  // ── Issuances ───────────────────────────────────────────────────────────────
  async issuances(f: IssuanceFilter = {}): Promise<IssuancePage> {
    const res = await apiClient.get<ApiResponse<IssuancePage>>(`${base}/issuances`, { params: cleanFilter(f) });
    return res.data.data ?? { items: [], nextCursor: null };
  },
  /** The CSV of the certificates to revoke by hand at an outside CA (state revocation_manual only). */
  manualRevocationsCsv: (f: Omit<IssuanceFilter, 'state' | 'cursor' | 'limit'> = {}): Promise<PkiDownload> =>
    download(`${base}/issuances`, 'manual-revocations.csv', { ...cleanFilter(f), state: 'revocation_manual', format: 'csv' }),
  async renew(id: string): Promise<{ issuanceId: string; deviceId: number }> {
    const res = await apiClient.post<ApiResponse<{ issuanceId: string; deviceId: number }>>(`${base}/issuances/${id}/renew`);
    return res.data.data!;
  },
  /** The guarded action mdm.revoke_credentials (the console uses the guard dialog, which posts to /guard/actions). */
  async revoke(input: CredentialRevokeInput & { justification: string; ticket?: string; confirm?: unknown }): Promise<GuardOutcome> {
    const res = await apiClient.post<ApiResponse<GuardOutcome>>(`${base}/issuances/revoke`, input);
    return res.data.data!;
  },
  async confirmRevoked(id: string): Promise<void> {
    await apiClient.post(`${base}/issuances/${id}/confirm-revoked`);
  },

  /** Subscribes to pki.issuance_changed (ids only: the caller reloads). Returns the unsubscriber. */
  onIssuanceChanged(listener: (payload: { issuanceIds?: string[]; deviceIds?: number[] }) => void): () => void {
    return registerSocketListener(SocketEvents.PKI_ISSUANCE_CHANGED, listener as (...args: unknown[]) => void);
  },
};
