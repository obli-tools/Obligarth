import type { Knex } from 'knex';
import { config } from '../../../config';
import { family, single, type MetricFamily } from '../../../ops/metrics';
import { signDownload, verifyDownload } from '../../../surface/tokens';
import type { InternalVersion } from './manifest';

export { manifestPlist, parseByteRange, type ByteRangeAsk } from './manifest';
export type { InternalVersion };

/** The file kind of an IPA version (versions.ts IPA_EXT; not imported: the reconciliation loads this module). */
const IPA_EXT = 'ipa';

// =============================================================================
// The delivery of an internal app to a device (P0-7 §4.3, T6; D13): the command InstallApplication names the manifest
// of the version by a URL signed for the device (surface/tokens.ts, 15 days):
//   https://<mdm public base>/t/<key of the tenant>/apps/<version uuid>/manifest.plist?t=<token>
// and the manifest names the IPA by a URL signed the same way (…/app.ipa?t=<token>). Both are served by the device
// surface (apple/enrollment/surface.ts) only when every condition holds; otherwise the same 404:
//   - the token is valid (signature over the tenant of the key, not expired) and names the version of the path;
//   - the device is the tenant's, under management (enrolled or awaiting its configuration);
//   - the version is an IPA of an internal app of the tenant (not archived), not withdrawn;
//   - an InstallApplication of the app (policyRef 'app:<identifier>@…') naming this version's manifest was written for
//     this device less than 15 days ago and reached it, or is on its way (queued, sent, not now, acknowledged): the
//     principle of legacyAgent/packages.ts (a file is served for a command that names it).
// The IPA is read from the tenant's store by range (blobStore.openRange); at most MAX_CONCURRENT_DOWNLOADS IPA
// downloads of one tenant at a time (503 beyond). Counters for the metrics registry, never a tenant label. Never the
// URL nor the token in a log line.
// =============================================================================

/** How long after its InstallApplication a device may fetch the manifest and the IPA (the life of the token). */
export const COMMAND_WINDOW_DAYS = 15;
/** Simultaneous IPA downloads of one tenant. */
export const MAX_CONCURRENT_DOWNLOADS = 20;
const OPEN_OR_DELIVERED = ['queued', 'sent', 'notnow', 'acknowledged'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

interface VersionRow {
  id: number; uuid: string; app_id: number; state: InternalVersion['state']; sha256: string; size_bytes: string | number; bundle_version: string;
  short_version: string | null; identifier: string; name: string;
}

const versionOf = (r: VersionRow): InternalVersion => ({
  id: Number(r.id), uuid: String(r.uuid).toLowerCase(), appId: Number(r.app_id), state: r.state, sha256: String(r.sha256).trim(),
  sizeBytes: Number(r.size_bytes), bundleVersion: r.bundle_version, shortVersion: r.short_version ?? null, identifier: r.identifier, name: r.name,
});

const versions = (q: Knex | Knex.Transaction, tenantId: number) => q('app_versions as v')
  .join('apps as a', function j() { this.on('a.tenant_id', '=', 'v.tenant_id').andOn('a.id', '=', 'v.app_id'); })
  .where({ 'v.tenant_id': tenantId, 'v.file_kind': IPA_EXT, 'a.kind': 'enterprise' }).whereNull('a.archived_at')
  .select('v.id', 'v.uuid', 'v.app_id', 'v.state', 'v.sha256', 'v.size_bytes', 'v.bundle_version', 'v.short_version', 'a.identifier', 'a.name');

/** The version a ManifestRef names (the app's uuid and the file's SHA-256); null: gone, or its app archived. */
export async function internalVersionOf(q: Knex | Knex.Transaction, tenantId: number, ref: { appUuid: string; sha256: string }):
  Promise<InternalVersion | null> {
  const r = await versions(q, tenantId).where({ 'a.uuid': ref.appUuid, 'v.sha256': ref.sha256 }).first() as VersionRow | undefined;
  return r ? versionOf(r) : null;
}

/** The public base of the device surface, or null while the Apple integration is off or has none. */
function publicBase(): string | null {
  const base = config.apple.mode === 'on' ? config.apple.mdmPublicBase : null;
  return base ? base.replace(/\/+$/, '') : null;
}

/** The path of a file of a version on the device surface. */
export const downloadPath = (key: string, versionUuid: string, file: 'manifest.plist' | 'app.ipa'): string => `/t/${key}/apps/${versionUuid}/${file}`;

/** A signed URL of a file of a version for a device, with the key of the tenant given. */
export async function signedUrl(key: string, tenantId: number, deviceId: number, versionUuid: string, file: 'manifest.plist' | 'app.ipa'): Promise<string | null> {
  const base = publicBase();
  if (!base) return null;
  const token = await signDownload({ tenantId, deviceId, versionUuid });
  return `${base}${downloadPath(key, versionUuid, file)}?t=${encodeURIComponent(token)}`;
}

/**
 * The URL of the manifest of a version, signed for a device (the reconciliation, when it writes the command); null
 * when it cannot be made (no public base, the tenant without its MDM key). In the caller's tenant context.
 */
export async function manifestUrlFor(q: Knex | Knex.Transaction, tenantId: number, deviceId: number, versionUuid: string): Promise<string | null> {
  if (!publicBase() || !UUID_RE.test(versionUuid)) return null;
  const t = await q('tenants').where({ id: tenantId }).first('mdm_key') as { mdm_key: string | null } | undefined;
  if (!t?.mdm_key) return null;
  return signedUrl(t.mdm_key, tenantId, deviceId, versionUuid, 'manifest.plist');
}

/** What a granted download serves. */
export interface DownloadGrant {
  deviceId: number;
  version: InternalVersion;
}

/**
 * Every condition of a download (header of this module), in the tenant's context (`q`): the grant, or null whatever
 * failed (the caller answers the same 404).
 */
export async function downloadAccess(q: Knex | Knex.Transaction, tenantId: number, versionUuidRaw: string, token: unknown): Promise<DownloadGrant | null> {
  const versionUuid = String(versionUuidRaw ?? '').toLowerCase();
  if (!UUID_RE.test(versionUuid)) return null;
  const claims = await verifyDownload(token, { tenantId, versionUuid });
  if (!claims) return null;
  const device = await q('devices').where({ tenant_id: tenantId, id: claims.deviceId }).whereIn('enrollment_state', ['enrolled', 'awaiting_configuration'])
    .first('id');
  if (!device) return null;
  const r = await versions(q, tenantId).where({ 'v.uuid': versionUuid }).first() as VersionRow | undefined;
  if (!r || r.state === 'withdrawn') return null;
  const version = versionOf(r);
  const marker = `/apps/${version.uuid}/manifest.plist?`;
  const prefix = `app:${version.identifier}@`;
  const cmd = await q('mdm_command_targets as t')
    .join('mdm_commands as c', function j() { this.on('c.id', '=', 't.command_id').andOn('c.tenant_id', '=', 't.tenant_id'); })
    .where({ 't.tenant_id': tenantId, 't.device_id': claims.deviceId, 'c.request_type': 'InstallApplication' })
    .whereIn('t.state', OPEN_OR_DELIVERED)
    .whereRaw(`c.created_at > now() - make_interval(days => ${COMMAND_WINDOW_DAYS})`)
    .whereRaw("left(c.params->>'policyRef', ?) = ?", [prefix.length, prefix])
    .whereRaw("strpos(c.params->>'manifestURL', ?) > 0", [marker])
    .first('c.id');
  if (!cmd) return null;
  return { deviceId: claims.deviceId, version };
}

// ── Simultaneous downloads and counters ─────────────────────────────────────────

const inFlight = new Map<number, number>();

/** Takes a slot of the tenant's downloads; false beyond MAX_CONCURRENT_DOWNLOADS. */
export function acquireDownloadSlot(tenantId: number): boolean {
  const n = inFlight.get(tenantId) ?? 0;
  if (n >= MAX_CONCURRENT_DOWNLOADS) return false;
  inFlight.set(tenantId, n + 1);
  return true;
}

export function releaseDownloadSlot(tenantId: number): void {
  const n = (inFlight.get(tenantId) ?? 0) - 1;
  if (n > 0) inFlight.set(tenantId, n); else inFlight.delete(tenantId);
}

export type DownloadFile = 'manifest' | 'ipa';
export type DownloadOutcome = 'ok' | 'partial' | 'not_found' | 'busy' | 'range_not_satisfiable' | 'failed';

const counts = new Map<string, number>();
let bytesServed = 0;

export function countDownload(file: DownloadFile, outcome: DownloadOutcome): void {
  const k = `${file}|${outcome}`;
  counts.set(k, (counts.get(k) ?? 0) + 1);
}

export function countDownloadBytes(n: number): void {
  if (Number.isFinite(n) && n > 0) bytesServed += n;
}

/** The families of the metrics registry (no tenant label). */
export function downloadMetricsFamilies(): MetricFamily[] {
  let busy = 0;
  for (const n of inFlight.values()) busy += n;
  return [
    family('obligarth_app_downloads_total', 'Downloads of internal apps by the devices (manifest, IPA) by outcome', 'counter',
      [...counts].map(([k, value]) => { const [file, outcome] = k.split('|'); return { labels: { file, outcome }, value }; })),
    single('obligarth_app_download_bytes_total', 'Bytes of IPA files served to the devices', 'counter', bytesServed),
    single('obligarth_app_downloads_in_flight', 'IPA downloads in progress', 'gauge', busy),
  ];
}

/** Tests only. */
export function resetDownloadStateForTests(): void {
  inFlight.clear();
  counts.clear();
  bytesServed = 0;
}
