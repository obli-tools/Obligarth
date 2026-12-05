import { X509Certificate, createHash } from 'node:crypto';
import { DerError, signedDataContent } from '../../../apple/commands/der';
import { PlistData, PlistDate, PlistError, PlistReal, parsePlist, type PlistDict, type PlistValue } from '../../../apple/commands/plist';

// =============================================================================
// The provisioning profile embedded in an IPA (embedded.mobileprovision, P0-7 §4.3, D8): a CMS SignedData whose
// content is an XML property list. Read by signedDataContent (apple/commands/der.ts: definite lengths only) then the
// strict XML reader of the commands (no internal DTD, no entity besides the predefined ones). What the server keeps:
//   teamId (TeamIdentifier[0]), teamName, profileName (Name), expiresAt (ExpirationDate), provisionsAllDevices,
//   provisionedDevices (the UDIDs of an ad hoc or development profile, 1000 at most), getTaskAllow
//   (Entitlements.get-task-allow: a development build), certs (DeveloperCertificates: SHA-256 and notAfter).
// The signature of the profile is not verified here (Apple's chain is not pinned by the server): the device checks it
// at the installation; what is read only classifies the build (enterprise, ad hoc, development refused) and dates its
// expiry. Pure (no import of the server): the unit tests load it alone.
// =============================================================================

export const MAX_PROFILE_BYTES = 1024 * 1024;
export const MAX_PROVISIONED_DEVICES = 1000;
export const MAX_DEVELOPER_CERTIFICATES = 50;

/** Apple's team identifiers are 10 upper-case alphanumerics; a little leeway, never a separator. */
const TEAM_ID_RE = /^[A-Z0-9]{8,16}$/;
const UDID_RE = /^[0-9A-Fa-f-]{24,64}$/;

export class ProvisioningError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ProvisioningError';
  }
}

const fail = (message: string): never => { throw new ProvisioningError(message); };

export interface ProvisioningCert {
  sha256: string;
  notAfter: string;
}

export interface ProvisioningProfile {
  teamId: string;
  teamName: string | null;
  profileName: string | null;
  expiresAt: string | null;
  provisionsAllDevices: boolean;
  provisionedDevices: string[];
  getTaskAllow: boolean;
  certs: ProvisioningCert[];
}

const isDict = (v: PlistValue | undefined): v is PlistDict =>
  !!v && typeof v === 'object' && !Array.isArray(v) && !(v instanceof PlistData) && !(v instanceof PlistDate) && !(v instanceof PlistReal);

const text = (v: PlistValue | undefined, max = 255): string | null => {
  if (typeof v !== 'string') return null;
  // eslint-disable-next-line no-control-regex
  const s = v.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  return s ? s.slice(0, max) : null;
};

function certOf(v: PlistValue): ProvisioningCert {
  if (!(v instanceof PlistData)) return fail('DeveloperCertificates holds something else than data');
  let cert: X509Certificate;
  try {
    cert = new X509Certificate(v.value);
  } catch {
    return fail('a developer certificate does not read');
  }
  const notAfter = new Date(cert.validTo);
  if (Number.isNaN(notAfter.getTime())) fail('a developer certificate has no expiry');
  return { sha256: createHash('sha256').update(v.value).digest('hex'), notAfter: notAfter.toISOString() };
}

/** Reads an embedded.mobileprovision. Throws ProvisioningError. */
export function parseProvisioningProfile(buf: Buffer): ProvisioningProfile {
  if (buf.length === 0 || buf.length > MAX_PROFILE_BYTES) fail('profile empty or too large');
  let content: Buffer | null;
  try {
    content = signedDataContent(buf);
  } catch (err) {
    if (err instanceof DerError) return fail(`unreadable signed profile: ${err.message}`);
    throw err;
  }
  if (!content) return fail('the profile is not a CMS SignedData');
  let root: PlistValue;
  try {
    root = parsePlist(content.toString('utf8'));
  } catch (err) {
    if (err instanceof PlistError) return fail(`unreadable profile content: ${err.message}`);
    throw err;
  }
  if (!isDict(root)) return fail('the profile content is not a dictionary');
  const teams = root.TeamIdentifier;
  const teamId = Array.isArray(teams) && typeof teams[0] === 'string' ? teams[0].trim() : '';
  if (!TEAM_ID_RE.test(teamId)) fail('TeamIdentifier missing or malformed');
  const exp = root.ExpirationDate;
  const expiresAt = exp instanceof PlistDate ? exp.value.toISOString() : null;
  const provisionsAllDevices = root.ProvisionsAllDevices === true;
  const devices = root.ProvisionedDevices;
  const provisionedDevices: string[] = [];
  if (devices !== undefined) {
    if (!Array.isArray(devices)) fail('ProvisionedDevices is not an array');
    if ((devices as PlistValue[]).length > MAX_PROVISIONED_DEVICES) fail('more than 1000 provisioned devices');
    for (const d of devices as PlistValue[]) {
      if (typeof d !== 'string' || !UDID_RE.test(d.trim())) fail('a provisioned device is not a UDID');
      provisionedDevices.push((d as string).trim());
    }
  }
  const ent = root.Entitlements;
  const getTaskAllow = isDict(ent) && ent['get-task-allow'] === true;
  const rawCerts = root.DeveloperCertificates;
  const certs: ProvisioningCert[] = [];
  if (rawCerts !== undefined) {
    if (!Array.isArray(rawCerts)) fail('DeveloperCertificates is not an array');
    if ((rawCerts as PlistValue[]).length > MAX_DEVELOPER_CERTIFICATES) fail('too many developer certificates');
    for (const c of rawCerts as PlistValue[]) certs.push(certOf(c));
  }
  return {
    teamId, teamName: text(root.TeamName), profileName: text(root.Name), expiresAt, provisionsAllDevices,
    provisionedDevices: [...new Set(provisionedDevices)], getTaskAllow, certs,
  };
}
