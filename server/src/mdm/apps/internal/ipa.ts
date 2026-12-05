import type { IpaSigningInfo } from '@obligarth/shared';
import { BplistError, readAnyPlist } from './bplist';
import { ProvisioningError, parseProvisioningProfile, type ProvisioningProfile } from './provisioning';
import { ZipError, withZip, type ZipArchive } from './zipReader';
import { PlistError, type PlistDict, type PlistValue } from '../../../apple/commands/plist';

// =============================================================================
// What the server reads of an uploaded IPA (P0-7 §4.3, D8): Payload/<X>.app/Info.plist (binary or XML) and
// Payload/<X>.app/embedded.mobileprovision, through the bounded readers of this folder (4 MiB inflated per entry).
// Checks (each refusal an IpaError, answered 422 with its code):
//   - one app bundle under Payload/ (notAnIpa otherwise), its Info.plist a dictionary (ipaUnreadable);
//   - CFBundleIdentifier of the format of apps.identifier (apps_identifier_format: invalidBundleIdentifier),
//     CFBundleVersion present (invalidBundleVersion);
//   - the embedded profile present (profileMissing); get-task-allow true: a development build (developmentBuild, D8);
//     expired (profileExpired); ProvisionsAllDevices: 'enterprise'; ProvisionedDevices: 'ad_hoc' (1000 UDIDs at
//     most); neither (an App Store distribution): profileUnsupported;
//   - UIDeviceFamily (1: ios, 2: ipados; absent: ios) gives the platforms, none of them: unsupportedPlatform;
//     MinimumOSVersion kept when of the form of app_versions.minimum_os_version.
// The certificate dated is the one of the profile's developer certificates that expires first (the profile lists the
// distribution certificate; an older one that expires first is the conservative date of the alerts). Pure (no import
// of the server): the unit tests load it alone.
// =============================================================================

/** apps_identifier_format (mdm_model_expand). */
export const BUNDLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;
/** app_versions_minimum_os_check. */
const MIN_OS_RE = /^[0-9]{1,4}(\.[0-9]{1,4}){0,3}$/;
const INFO_RE = /^Payload\/([^/]+)\.app\/Info\.plist$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
/** The bound of an entry read (Info.plist, embedded.mobileprovision). */
export const IPA_ENTRY_MAX = 4 * 1024 * 1024;

export type IpaErrorCode = 'notAnIpa' | 'ipaUnreadable' | 'invalidBundleIdentifier' | 'invalidBundleVersion' | 'profileMissing'
  | 'profileUnreadable' | 'developmentBuild' | 'profileExpired' | 'profileUnsupported' | 'unsupportedPlatform';

export class IpaError extends Error {
  readonly code: IpaErrorCode;
  readonly status = 422;
  constructor(code: IpaErrorCode, message: string) {
    super(message);
    this.name = 'IpaError';
    this.code = code;
  }
}

const refuse = (code: IpaErrorCode, message: string): never => { throw new IpaError(code, message); };

export interface ParsedIpa {
  identifier: string;
  name: string;
  bundleVersion: string;
  shortVersion: string | null;
  minimumOsVersion: string | null;
  supportedPlatforms: Array<'ios' | 'ipados'>;
  signing: IpaSigningInfo;
  /** The UDIDs of an ad hoc profile; null for an enterprise one. */
  provisionedUdids: string[] | null;
}

const isDict = (v: PlistValue): v is PlistDict => !!v && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;

/** A string of the Info.plist, without control character, 1 to `max` characters; null otherwise. */
function str(v: PlistValue | undefined, max: number): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim();
  if (!s || s.length > max || CONTROL_RE.test(s)) return null;
  return s;
}

/** The platforms of UIDeviceFamily (1: iPhone, 2: iPad), iPhone when absent. */
export function platformsOfFamily(v: PlistValue | undefined): Array<'ios' | 'ipados'> {
  if (v === undefined) return ['ios'];
  const list = Array.isArray(v) ? v : [v];
  const out = new Set<'ios' | 'ipados'>();
  for (const x of list) {
    const n = typeof x === 'string' ? Number(x) : typeof x === 'bigint' ? Number(x) : x;
    if (n === 1) out.add('ios');
    if (n === 2) out.add('ipados');
  }
  return [...out].sort();
}

/** The kind of a profile, its checks applied (development and expired refused; App Store distribution refused). */
export function signingOf(p: ProvisioningProfile, now: Date): { signing: IpaSigningInfo; udids: string[] | null } {
  if (p.getTaskAllow) refuse('developmentBuild', 'A development build (get-task-allow) is refused: sign it for Enterprise or ad hoc distribution');
  if (!p.expiresAt) refuse('profileUnreadable', 'The provisioning profile has no expiration date');
  if (new Date(p.expiresAt as string).getTime() <= now.getTime()) refuse('profileExpired', 'The provisioning profile of this IPA is expired');
  let kind: IpaSigningInfo['profileKind'];
  if (p.provisionsAllDevices) kind = 'enterprise';
  else if (p.provisionedDevices.length > 0) kind = 'ad_hoc';
  else return refuse('profileUnsupported', 'The provisioning profile is neither an Enterprise nor an ad hoc one');
  const first = [...p.certs].sort((a, b) => a.notAfter.localeCompare(b.notAfter))[0] ?? null;
  return {
    signing: {
      teamId: p.teamId, teamName: p.teamName, profileName: p.profileName, profileKind: kind, profileExpiresAt: p.expiresAt,
      certExpiresAt: first?.notAfter ?? null, certSha256: first?.sha256 ?? null,
    },
    udids: kind === 'ad_hoc' ? p.provisionedDevices : null,
  };
}

/** The Info.plist dictionary of an IPA and its profile, read from an open archive. */
async function readBundle(zip: ZipArchive): Promise<{ info: PlistDict; profile: Buffer | null }> {
  const apps = zip.entries.filter((e) => INFO_RE.test(e.name));
  if (apps.length !== 1) refuse('notAnIpa', apps.length === 0 ? 'No app bundle under Payload/' : 'More than one app bundle under Payload/');
  const dir = (INFO_RE.exec(apps[0].name) as RegExpExecArray)[1];
  const info = readAnyPlist(await zip.read(apps[0].name, IPA_ENTRY_MAX));
  if (!isDict(info)) refuse('ipaUnreadable', 'Info.plist is not a dictionary');
  const profileEntry = zip.entry(`Payload/${dir}.app/embedded.mobileprovision`);
  const profile = profileEntry ? await zip.read(profileEntry, IPA_ENTRY_MAX) : null;
  return { info: info as PlistDict, profile };
}

/** Reads and checks an IPA stored at `file`. Throws IpaError. */
export async function parseIpa(file: string, now: Date = new Date()): Promise<ParsedIpa> {
  let bundle: { info: PlistDict; profile: Buffer | null };
  try {
    bundle = await withZip(file, readBundle);
  } catch (err) {
    if (err instanceof IpaError) throw err;
    if (err instanceof ZipError) return refuse(err.code === 'not_zip' ? 'notAnIpa' : 'ipaUnreadable', `The archive does not read (${err.code})`);
    if (err instanceof BplistError || err instanceof PlistError) return refuse('ipaUnreadable', 'Info.plist does not read');
    throw err;
  }
  const { info } = bundle;
  const identifier = typeof info.CFBundleIdentifier === 'string' ? info.CFBundleIdentifier.trim() : '';
  if (!BUNDLE_ID_RE.test(identifier)) refuse('invalidBundleIdentifier', 'CFBundleIdentifier is missing or of an invalid format');
  const bundleVersion = str(info.CFBundleVersion, 64);
  if (!bundleVersion) return refuse('invalidBundleVersion', 'CFBundleVersion is missing or invalid');
  const shortVersion = str(info.CFBundleShortVersionString, 64);
  const name = str(info.CFBundleDisplayName, 255) ?? str(info.CFBundleName, 255) ?? identifier;
  const minOs = str(info.MinimumOSVersion, 32);
  const minimumOsVersion = minOs && MIN_OS_RE.test(minOs) ? minOs : null;
  const supportedPlatforms = platformsOfFamily(info.UIDeviceFamily);
  if (supportedPlatforms.length === 0) refuse('unsupportedPlatform', 'The app is for neither iPhone nor iPad');
  if (!bundle.profile) return refuse('profileMissing', 'The IPA carries no provisioning profile (embedded.mobileprovision)');
  let profile: ProvisioningProfile;
  try {
    profile = parseProvisioningProfile(bundle.profile);
  } catch (err) {
    if (err instanceof ProvisioningError) return refuse('profileUnreadable', 'The provisioning profile does not read');
    throw err;
  }
  const { signing, udids } = signingOf(profile, now);
  return { identifier, name, bundleVersion, shortVersion, minimumOsVersion, supportedPlatforms, signing, provisionedUdids: udids };
}
