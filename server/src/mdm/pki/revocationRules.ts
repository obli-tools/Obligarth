import type { CredentialRevokeReason } from '@obligarth/shared';
import { renewDueAt } from './model';

// =============================================================================
// Rules of the renewal and the revocation of the device certificates (lot P0-3, T6, §4.5, P03-D7, D9). Pure: the
// unit tests load them; mdm/pki/revocation.ts applies them.
// =============================================================================

/** The revocation of a certificate replaced by its renewal waits this long after the new one is seen (P03-D9). */
export const SUPERSEDED_REVOKE_DELAY_SECONDS = 24 * 3600;
/** A revocation still 'revoking' this long after it started is sent again by the daily scan. */
export const STALE_REVOKING_MS = 3600_000;
/** Issuances handled per job (renewal batch, revocation request). */
export const RENEWAL_BATCH = 500;
export const REVOKE_BATCH = 500;
/** Lines of the CSV export of the manual revocations, at most. */
export const CSV_MAX_ROWS = 10_000;

/** What a revocation does with one issuance, by its state, whether its certificate is known, and its connector. */
export type RevocationStep =
  | 'close'            // never delivered or not seen issued: superseded, its challenge erased; nothing to revoke
  | 'revoke_internal'  // apple-edge revokes it (revoking, then revoked)
  | 'manual'           // an outside CA: revocation_manual, the operator revokes it by hand
  | 'skip';            // closed already (failed, revoked, expired, waiting by hand, superseded without certificate)

export function revocationStep(state: string, hasCertificate: boolean, connectorKind: string): RevocationStep {
  if (state === 'preparing' || state === 'ready') return 'close';
  if (state === 'delivering' && !hasCertificate) return 'close';
  const revocable = state === 'issued' || state === 'superseded' || state === 'revoking' || state === 'delivering';
  if (!revocable || !hasCertificate) return 'skip';
  return connectorKind === 'internal' ? 'revoke_internal' : 'manual';
}

/** When an issued certificate is due for renewal; its not_before unknown: the window before its expiry only. */
export function renewalDueAt(notBefore: Date | null, notAfter: Date, renewBeforeDays: number): Date {
  if (!notBefore) return new Date(notAfter.getTime() - renewBeforeDays * 86400_000);
  return renewDueAt(notBefore, notAfter, renewBeforeDays);
}

/** Due for renewal at `now`: arrived at its renewal date and not expired (an expired one is 'expired', never renewed). */
export function renewalIsDue(notBefore: Date | null, notAfter: Date, renewBeforeDays: number, now: Date): boolean {
  return notAfter.getTime() > now.getTime() && renewalDueAt(notBefore, notAfter, renewBeforeDays).getTime() <= now.getTime();
}

const REASONS: readonly CredentialRevokeReason[] = ['superseded', 'cessationOfOperation', 'keyCompromise'];
export function isRevokeReason(v: unknown): v is CredentialRevokeReason {
  return typeof v === 'string' && (REASONS as readonly string[]).includes(v);
}

/** A cell of the CSV export: quoted, quotes doubled, and a leading formula character neutralised (a spreadsheet must
 *  never run a value of a certificate). */
export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? '' : v instanceof Date ? v.toISOString() : String(v);
  s = s.replace(/[\r\n]+/g, ' ');
  if (/^[=+\-@\t]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

export interface ManualRevocationRow {
  deviceName: string | null;
  serialNumber: string | null;
  issuer: string | null;
  subject: string | null;
  serialHex: string | null;
  certSha256: string | null;
  notAfter: Date | string | null;
  revokeReason: string | null;
}

/** The CSV of the certificates to revoke by hand at an outside CA (P03-D7): no secret, the facts of the certificates. */
export function manualRevocationCsv(rows: readonly ManualRevocationRow[]): string {
  const head = ['device', 'serial_number', 'issuer', 'subject', 'certificate_serial', 'sha256', 'not_after', 'reason'];
  const lines = [head.map(csvCell).join(',')];
  for (const r of rows) {
    lines.push([r.deviceName, r.serialNumber, r.issuer, r.subject, r.serialHex, r.certSha256, r.notAfter, r.revokeReason].map(csvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

/** The opaque cursor of the list of issuances: (created_at, id) of the last row given. */
export function encodeCursor(createdAt: Date, id: string): string {
  return Buffer.from(`${createdAt.toISOString()}|${id}`, 'utf8').toString('base64url');
}

export function decodeCursor(cursor: unknown): { createdAt: Date; id: string } | null {
  if (typeof cursor !== 'string' || !cursor || cursor.length > 200) return null;
  const [at, id] = Buffer.from(cursor, 'base64url').toString('utf8').split('|');
  const d = new Date(at ?? '');
  if (Number.isNaN(d.getTime()) || !/^[0-9a-f-]{36}$/.test(id ?? '')) return null;
  return { createdAt: d, id };
}
