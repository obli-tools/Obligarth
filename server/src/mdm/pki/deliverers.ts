import type { CredentialPlatform, CredentialProtocol, Platform } from '@obligarth/shared';

// =============================================================================
// Dynamic certificates, the deliverers (P0-3 §4.3 deliverers.ts): one per platform family, which says whether a device
// can receive the certificate of a template. Only 'apple' is implemented (a profile, §4.4, or a DDM asset, §4.7).
// 'android' is reserved for P0-9 and never delivers here: there the key pair will live under the alias
// obg-<first 12 hex of the template id>, the ONC network will name it (ClientCertType: KeyPairAlias) and the bridge
// app will install it through the delegated scope CERT_INSTALL. Pure: the unit tests load it.
// =============================================================================

/** The device facts a deliverer reads. */
export interface DeliveryDevice {
  platform: Platform | string;
  /** Dotted OS version ('17.4.1'), when known. */
  osVersion: string | null;
}

/** The template facts a deliverer reads. */
export interface DeliveryTemplate {
  id: string;
  protocol: CredentialProtocol;
  platforms: readonly CredentialPlatform[];
}

export type DeliveryRefusal = 'not_applicable' | 'os_too_old' | 'platform_not_supported';
export type DeliveryVerdict = { ok: true } | { ok: false; reason: DeliveryRefusal };

export interface CredentialDeliverer {
  platform: CredentialPlatform;
  /** The device platforms this deliverer serves. */
  devicePlatforms: readonly string[];
  canDeliver(device: DeliveryDevice, template: DeliveryTemplate): DeliveryVerdict;
}

const deliverers = new Map<CredentialPlatform, CredentialDeliverer>();

/** Declares the deliverer of a platform family; twice is a defect of the code. */
export function registerCredentialDeliverer(d: CredentialDeliverer): void {
  if (deliverers.has(d.platform)) throw new Error(`credential deliverer ${d.platform} declared twice`);
  deliverers.set(d.platform, Object.freeze({ ...d }));
}

/** The deliverer that serves a device platform, if any. */
export function delivererFor(devicePlatform: string): CredentialDeliverer | undefined {
  for (const d of deliverers.values()) if (d.devicePlatforms.includes(devicePlatform)) return d;
  return undefined;
}

/** Whether a device can receive the certificate of a template (no deliverer: platform_not_supported). */
export function canDeliverCredential(device: DeliveryDevice, template: DeliveryTemplate): DeliveryVerdict {
  const d = delivererFor(device.platform);
  if (!d) return { ok: false, reason: 'platform_not_supported' };
  if (!template.platforms.includes(d.platform)) return { ok: false, reason: 'not_applicable' };
  return d.canDeliver(device, template);
}

/** The major version of a dotted OS version, or null. */
function majorOf(version: string | null): number | null {
  const m = /^(\d{1,3})(?:\.\d{1,3}){0,2}$/.exec(version ?? '');
  return m ? Number(m[1]) : null;
}

/** ACME on iOS and iPadOS 16 or later (§4.8); macOS waits for P0-6, tvOS and visionOS are not served. */
const ACME_MIN_MAJOR: Readonly<Record<string, number>> = { ios: 16, ipados: 16 };
/** SCEP: every Apple platform the MDM manages. */
const APPLE_DEVICE_PLATFORMS = ['ios', 'ipados', 'macos', 'tvos', 'visionos'] as const;

export const appleCredentialDeliverer: CredentialDeliverer = {
  platform: 'apple',
  devicePlatforms: APPLE_DEVICE_PLATFORMS,
  canDeliver(device, template) {
    if (!(APPLE_DEVICE_PLATFORMS as readonly string[]).includes(device.platform)) return { ok: false, reason: 'platform_not_supported' };
    if (!template.platforms.includes('apple')) return { ok: false, reason: 'not_applicable' };
    if (template.protocol === 'acme') {
      const min = ACME_MIN_MAJOR[device.platform];
      if (min === undefined) return { ok: false, reason: 'not_applicable' };
      const major = majorOf(device.osVersion);
      if (major === null || major < min) return { ok: false, reason: 'os_too_old' };
    }
    return { ok: true };
  },
};

/** Reserved for P0-9 (see the head of the file): never delivers until then. */
export const androidCredentialDeliverer: CredentialDeliverer = {
  platform: 'android',
  devicePlatforms: ['android'],
  canDeliver() {
    return { ok: false, reason: 'platform_not_supported' };
  },
};

/** The alias of the key pair of a template on an Android device (P0-9): obg-<first 12 hex of the template id>. */
export function androidKeyAlias(templateId: string): string {
  return `obg-${templateId.replace(/-/g, '').toLowerCase().slice(0, 12)}`;
}

let registered = false;

/** The deliverers of P0-3 (modules/pki.ts). */
export function registerCredentialDeliverers(): void {
  if (registered) return;
  registered = true;
  registerCredentialDeliverer(appleCredentialDeliverer);
  registerCredentialDeliverer(androidCredentialDeliverer);
}
