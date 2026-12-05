// Inventory of an Android device minimised at the ingestion (sections 8.1, 8.2; AN19, REQ-01, criterion 6): the
// compiler already asks Google for the least (statusReportingSettings by ownership), and the ingester filters again
// (a device may apply its policy late, a field not asked for is dropped). A personal device (work profile on a
// personal device) never has a serial number, an IMEI, a network datum, a memory datum nor a personal app in base:
// Google reports the apps of the work profile only, and nothing else is kept. Pure: unit tests U-A10.

export interface AndroidPrivacyRules {
  /** Network information of a company device (operator by default; IMEI only when the tenant's rule allows it). */
  networkInfo: boolean;
  imei: boolean;
}

/** The rules of before P0-13, by ownership: the fallback of a tenant without a version of the ownership's privacy
 *  profile (privacy/profiles.ts androidPrivacyRulesFor, which the ingestion and the compilation call). */
export const DEFAULT_PRIVACY: Readonly<Record<'corporate' | 'corporate_personal' | 'personal', AndroidPrivacyRules>> = {
  corporate: { networkInfo: true, imei: false },
  corporate_personal: { networkInfo: false, imei: false },
  personal: { networkInfo: false, imei: false },
};

export interface FilteredInventory {
  serialNumber: string | null;
  brand: string | null;
  model: string | null;
  osVersion: string | null;
  osBuild: string | null;
  apiLevel: number | null;
  securityPatchLevel: string | null;
  storageTotal: number | null;
  storageAvailable: number | null;
  hardwareInfo: Record<string, string> | null;
  softwareInfo: Record<string, string>;
  networkInfo: Record<string, string> | null;
  apps: AndroidAppRow[];
}

export interface AndroidAppRow {
  identifier: string;
  name: string | null;
  version: string | null;
  shortVersion: string | null;
  state: string | null;
  /** applicationSource SYSTEM_APP_FACTORY_VERSION or SYSTEM_APP_UPDATED_VERSION; null when Google does not say. */
  isSystem: boolean | null;
  installer: string | null;
}

const str = (v: unknown, max: number): string | null => (typeof v === 'string' && v.trim() !== '' ? v.trim().slice(0, max) : null);
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {});
const PACKAGE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;
const PATCH_LEVEL = /^\d{4}-\d{2}-\d{2}$/;
const MAX_APPS = 2_000;
const SYSTEM_SOURCES = new Set(['SYSTEM_APP_FACTORY_VERSION', 'SYSTEM_APP_UPDATED_VERSION']);
const packageOf = (v: unknown): string | null => { const p = str(v, 255); return p && PACKAGE.test(p) ? p : null; };
/** SoftwareInfo.systemUpdateInfo.updateStatus of AMAPI (P0-8 T3: the adoption of OS versions). Not personal data:
 *  kept for every ownership; a value outside this list is dropped. */
export const SYSTEM_UPDATE_STATUSES = ['UPDATE_STATUS_UNKNOWN', 'UP_TO_DATE', 'UNKNOWN_UPDATE_AVAILABLE', 'SECURITY_UPDATE_AVAILABLE', 'OS_UPDATE_AVAILABLE'] as const;
const UPDATE_STATUS_SET = new Set<string>(SYSTEM_UPDATE_STATUSES);
// RFC 3339 (AMAPI Timestamp): a date, a time with an optional fraction (up to nanoseconds), Z or an offset.
const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-](\d{2}):(\d{2}))$/;
const rfc3339 = (v: unknown): string | null => {
  const s = str(v, 40);
  const m = s ? RFC3339.exec(s) : null;
  if (!s || !m) return null;
  const [y, mo, d, hh, mi, ss] = m.slice(1, 7).map(Number);
  const day = new Date(Date.UTC(y, mo - 1, d));
  // A real calendar date and time (no 30 February, no 25:00).
  if (day.getUTCFullYear() !== y || day.getUTCMonth() !== mo - 1 || day.getUTCDate() !== d) return null;
  if (hh > 23 || mi > 59 || ss > 59 || (m[9] !== undefined && (Number(m[9]) > 23 || Number(m[10]) > 59))) return null;
  return s;
};

/** The inventory of a Device for its ownership and the tenant's rules. */
export function filterInventory(device: Record<string, unknown>, ownership: string, rules?: AndroidPrivacyRules): FilteredInventory {
  const company = ownership === 'corporate' || ownership === 'corporate_personal';
  const r = rules ?? DEFAULT_PRIVACY[company ? (ownership as 'corporate' | 'corporate_personal') : 'personal'];
  const hw = obj(device.hardwareInfo);
  const sw = obj(device.softwareInfo);
  const net = obj(device.networkInfo);
  const patch = str(sw.securityPatchLevel, 10);
  const softwareInfo: Record<string, string> = {};
  for (const k of ['androidVersion', 'androidBuildNumber', 'securityPatchLevel', 'primaryLanguageCode', 'androidDevicePolicyVersionName']) {
    const v = str(sw[k], 120);
    if (v) softwareInfo[k] = v;
  }
  // systemUpdateInfo flattened (P0-8 T3): the status from a closed list, the time it was received as RFC 3339.
  const sui = obj(sw.systemUpdateInfo);
  const updateStatus = str(sui.updateStatus, 40);
  if (updateStatus && UPDATE_STATUS_SET.has(updateStatus)) softwareInfo.systemUpdateStatus = updateStatus;
  const received = rfc3339(sui.updateReceivedTime);
  if (received) softwareInfo.systemUpdateReceivedTime = received;
  let hardwareInfo: Record<string, string> | null = null;
  if (company) {
    hardwareInfo = {};
    for (const k of ['brand', 'manufacturer', 'model', 'hardware']) {
      const v = str(hw[k], 120);
      if (v) hardwareInfo[k] = v;
    }
  }
  let networkInfo: Record<string, string> | null = null;
  if (company && r.networkInfo) {
    networkInfo = {};
    const op = str(net.networkOperatorName, 120);
    if (op) networkInfo.networkOperatorName = op;
    if (r.imei) {
      const imei = str(net.imei, 32);
      if (imei) networkInfo.imei = imei;
    }
    // Never the phone number (v1), the MEID, the ICCID nor the Wi-Fi MAC address.
  }
  let storageTotal: number | null = null;
  let storageAvailable: number | null = null;
  if (company) {
    const mem = obj(device.memoryInfo);
    const total = Number(mem.totalInternalStorage);
    if (Number.isFinite(total) && total >= 0) storageTotal = Math.trunc(total);
    const events = Array.isArray(device.memoryEvents) ? device.memoryEvents as unknown[] : [];
    const last = events.map(obj).filter((e) => e.eventType === 'EXTERNAL_STORAGE_DETECTED' ? false : Number.isFinite(Number(e.byteCount)))
      .sort((a, b) => Date.parse(String(b.createTime ?? '')) - Date.parse(String(a.createTime ?? '')))[0];
    if (last) storageAvailable = Math.trunc(Number(last.byteCount));
  }
  const apps: AndroidAppRow[] = [];
  const seen = new Set<string>();
  for (const a of (Array.isArray(device.applicationReports) ? device.applicationReports as unknown[] : []).slice(0, MAX_APPS)) {
    const o = obj(a);
    const pkg = str(o.packageName, 255);
    if (!pkg || !PACKAGE.test(pkg) || seen.has(pkg)) continue;
    seen.add(pkg);
    apps.push({
      identifier: pkg, name: str(o.displayName, 255), version: str(o.versionName, 64),
      shortVersion: o.versionCode !== undefined && Number.isFinite(Number(o.versionCode)) ? String(Math.trunc(Number(o.versionCode))).slice(0, 64) : null,
      state: str(o.state, 32),
      isSystem: SYSTEM_SOURCES.has(String(o.applicationSource ?? '')) ? true : str(o.applicationSource, 64) ? false : null,
      installer: packageOf(o.installerPackageName),
    });
  }
  return {
    serialNumber: company ? str(hw.serialNumber, 64) : null,
    brand: str(hw.brand, 64),
    model: str(hw.model, 64),
    osVersion: str(sw.androidVersion, 200),
    osBuild: str(sw.androidBuildNumber, 32),
    apiLevel: Number.isInteger(device.apiLevel) ? Number(device.apiLevel) : null,
    securityPatchLevel: patch && PATCH_LEVEL.test(patch) ? patch : null,
    storageTotal,
    storageAvailable,
    hardwareInfo,
    softwareInfo,
    networkInfo,
    apps,
  };
}

/** The ownership of the instance for the ownership Google reports (null: unknown). */
export const ownershipOfMode = (mode: string): 'corporate' | 'corporate_personal' | 'personal' | null =>
  mode === 'work_profile_personal' ? 'personal' : mode === 'work_profile_corporate' ? 'corporate_personal'
    : mode === 'fully_managed' || mode === 'dedicated' ? 'corporate' : null;
