import QRCode from 'qrcode';
import { z } from 'zod';
import {
  LEGACY_AGENT_ADMIN_COMPONENT, LEGACY_AGENT_PROVISIONING_CONFIG_EXTRA, LEGACY_AGENT_PUBLIC_APK_PATH, SITE_PROVISIONING_WIFI_LIMITS as W,
  SITE_PROVISIONING_WIFI_SECURITIES, type SiteProvisioningWifiSecurity,
} from '@obligarth/shared';
import { AppError } from '../middleware/errorHandler';

// =============================================================================
// The QR code of Android's provisioning of a new phone with the bridge agent (agent 1.5.7; POST
// /api/sites/:id/provisioning-qr). On the welcome screen of a factory-reset phone, six taps open a QR reader; the setup
// wizard then reads this JSON (DevicePolicyManager, "It can also be used for QR code provisioning"):
//   PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME            tools.obli.obligarth.agent/.AgentAdminReceiver
//   PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION the public https link of one version of the agent (?v=)
//   PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM        "URL-safe base64 encoded SHA-256 checksum of any signature" of
//                                                       the APK: the SHA-256 of the signing certificate the versions
//                                                       table holds in hex (signer_sha256), unpadded
//   PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED          true (owner decision: the policy does the cleaning; without it
//                                                       the wizard disables the system apps it deems non-essential)
//   PROVISIONING_WIFI_SSID, _SECURITY_TYPE, _PASSWORD, _HIDDEN   only when the technician typed a network
//   PROVISIONING_ADMIN_EXTRAS_BUNDLE                    { obligarth_config: <configuration v1, base64url> }, the text
//                                                       behind OLQ1: in an enrollment QR code
// PROVISIONING_SKIP_ENCRYPTION is left out: its default (false, as in Google's sample) never skips the encryption.
// The text carries the token and maybe a Wi-Fi password: never stored, never logged. No database import: the unit
// tests load this module alone.
// =============================================================================

const EXTRA = 'android.app.extra';

export interface ProvisioningWifi { ssid: string; security: SiteProvisioningWifiSecurity; password: string | null; hidden: boolean }

// No control character (a QR reader or the JSON of the wizard could alter them); spaces are kept as typed.
const plain = (s: string): boolean => !/[\u0000-\u001f\u007f]/.test(s);

/** The Wi-Fi of the request. The messages name the field, never its value. */
export const ProvisioningWifiBody = z.object({
  ssid: z.string({ message: 'wifi.ssid: a text' }).min(1, 'wifi.ssid: required')
    .refine((s) => Buffer.byteLength(s, 'utf8') <= W.ssidBytes, `wifi.ssid: ${W.ssidBytes} bytes at most`).refine(plain, 'wifi.ssid: no control character'),
  security: z.enum(SITE_PROVISIONING_WIFI_SECURITIES, { message: 'wifi.security: WPA, WEP or NONE' }).optional(),
  password: z.string({ message: 'wifi.password: a text' }).min(1, 'wifi.password: empty').max(W.passwordMax, `wifi.password: ${W.passwordMax} characters at most`)
    .refine(plain, 'wifi.password: no control character').optional(),
  hidden: z.boolean({ message: 'wifi.hidden: a boolean' }).optional(),
}).strict();

/** The Wi-Fi as the QR code writes it: WPA with a password and NONE without when no type is given; a WPA passphrase
 *  has 8 characters at least, an open network no password. 400 invalidRequest otherwise (the field, never its value). */
export function provisioningWifi(w: z.infer<typeof ProvisioningWifiBody>): ProvisioningWifi {
  const security = w.security ?? (w.password ? 'WPA' : 'NONE');
  const bad = (m: string): AppError => new AppError(400, m, 'invalidRequest');
  if (security === 'NONE' && w.password) throw bad('wifi.password: an open network has none');
  if (security !== 'NONE' && !w.password) throw bad('wifi.password: required');
  if (security === 'WPA' && w.password!.length < W.passwordMin) throw bad(`wifi.password: ${W.passwordMin} characters at least`);
  return { ssid: w.ssid, security, password: w.password ?? null, hidden: w.hidden === true };
}

/** PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM from the SHA-256 (hex) of the signing certificate: base64url, unpadded. */
export function signatureChecksum(signerSha256: string): string {
  const hex = signerSha256.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error('signatureChecksum: not a SHA-256');
  return Buffer.from(hex, 'hex').toString('base64url');
}

/** The public https link of ONE version of the agent (GET /api/legacy-agent/public/agent.apk?v=: that version while it
 *  is not withdrawn, 404 after; never "the version served", which moves), or null: no public base, or not https (the
 *  setup wizard downloads over https only). */
export function provisioningApkUrl(publicUrl: string | undefined | null, versionCode: number): string | null {
  const base = (publicUrl || '').trim().replace(/\/+$/, '');
  if (!/^https:\/\/[^\s/]+/i.test(base) || !Number.isInteger(versionCode) || versionCode < 1) return null;
  return `${base}${LEGACY_AGENT_PUBLIC_APK_PATH}?v=${versionCode}`;
}

export interface ProvisioningQrParts {
  apkUrl: string;
  /** signer_sha256 of the version the link serves. */
  signerSha256: string;
  /** The configuration v1 in base64url (LegacyAgentTokenCreated.config). */
  config: string;
  wifi?: ProvisioningWifi | null;
}

/** The text of the QR code: the provisioning JSON, UTF-8. */
export function provisioningQrJson(p: ProvisioningQrParts): string {
  const w = p.wifi ?? null;
  return JSON.stringify({
    [`${EXTRA}.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME`]: LEGACY_AGENT_ADMIN_COMPONENT,
    [`${EXTRA}.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION`]: p.apkUrl,
    [`${EXTRA}.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM`]: signatureChecksum(p.signerSha256),
    [`${EXTRA}.PROVISIONING_LEAVE_ALL_SYSTEM_APPS_ENABLED`]: true,
    ...(w ? {
      [`${EXTRA}.PROVISIONING_WIFI_SSID`]: w.ssid,
      [`${EXTRA}.PROVISIONING_WIFI_SECURITY_TYPE`]: w.security,
      ...(w.password !== null ? { [`${EXTRA}.PROVISIONING_WIFI_PASSWORD`]: w.password } : {}),
      ...(w.hidden ? { [`${EXTRA}.PROVISIONING_WIFI_HIDDEN`]: true } : {}),
    } : {}),
    [`${EXTRA}.PROVISIONING_ADMIN_EXTRAS_BUNDLE`]: { [LEGACY_AGENT_PROVISIONING_CONFIG_EXTRA]: p.config },
  });
}

/** Level M as the other QR codes of the console: about 900 bytes without a Wi-Fi (version 24, 113 modules), 1 100 with
 *  an ordinary one (version 27, 125 modules), 1 400 with the longest SSID, passphrase and host names (version 31, 141
 *  modules); a QR code of level M holds 2 331 bytes (version 40). Measured in provisioningQr.test.ts. */
export const PROVISIONING_QR_LEVEL = 'M' as const;
/** Pixels per module (an exact scale: every module the same size, sharp when the browser enlarges the image) and the
 *  quiet zone of the standard (4 modules). */
const SCALE = 8;
const MARGIN = 4;

/** The image of a provisioning QR code: a PNG data URL. Never stored nor logged: it carries the token and the Wi-Fi. */
export function provisioningQrPng(text: string): Promise<string> {
  return QRCode.toDataURL(text, { errorCorrectionLevel: PROVISIONING_QR_LEVEL, margin: MARGIN, scale: SCALE });
}
