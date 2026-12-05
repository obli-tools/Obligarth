import type { Knex } from 'knex';
import { createHash } from 'node:crypto';
import {
  APP_INTERNAL_LIMITS, validateAppConfig, type AppConfigIssue, type AppConfigSpec, type JsonValue,
} from '@obligarth/shared';
import { AppError } from '../../middleware/errorHandler';
import { AppConfigSpecError, parseAppConfigSpec, specFitsApp, type AppConfigSpecWarning } from './appConfigSpec';

// =============================================================================
// The AppConfig specification of an app of the tenant (app_config_specs; P0-7 §4.5, T7): read, imported from an
// AppConfig XML file (appConfigSpec.ts, the strict reader), removed; and the check of a managed configuration
// against it at the publication of an assignment (publish.ts). Apple apps only (an Android app's managed
// configuration has its own schema, from Google Play: 422 appConfigSpecAppleOnly).
// The specification is the tenant's: an app of the master's shared library is checked against nothing here (the
// tenant cannot read the master's specification; its configuration is checked by the device).
// =============================================================================

export interface StoredAppConfigSpec {
  spec: AppConfigSpec;
  source: 'appconfig_xml' | 'manual';
  rawSha256: string | null;
  updatedAt: string;
}

interface SpecRow { spec: AppConfigSpec; source: 'appconfig_xml' | 'manual'; raw_sha256: string | null; updated_at: Date | string }

const toStored = (r: SpecRow): StoredAppConfigSpec => ({
  spec: r.spec, source: r.source, rawSha256: r.raw_sha256 ? r.raw_sha256.trim() : null, updatedAt: new Date(r.updated_at).toISOString(),
});

/** The app (of the tenant) a specification belongs to: an Apple app, 404 otherwise, 422 for an Android app. */
async function specApp(q: Knex | Knex.Transaction, tenantId: number, appId: number, lock = false): Promise<{ id: number; identifier: string }> {
  let qb = q('apps').where({ tenant_id: tenantId, id: appId });
  if (lock) qb = qb.forUpdate();
  const app = await qb.first('id', 'identifier', 'platform_family') as { id: number; identifier: string; platform_family: string } | undefined;
  if (!app) throw new AppError(404, 'App not found', 'appNotFound');
  if (app.platform_family !== 'apple') throw new AppError(422, 'An AppConfig specification describes an Apple app', 'appConfigSpecAppleOnly');
  return { id: Number(app.id), identifier: app.identifier };
}

/** The specification of an app of the tenant; null when it has none. */
export async function loadAppConfigSpec(q: Knex | Knex.Transaction, tenantId: number, appId: number): Promise<StoredAppConfigSpec | null> {
  const r = await q('app_config_specs').where({ tenant_id: tenantId, app_id: appId }).first('spec', 'source', 'raw_sha256', 'updated_at') as SpecRow | undefined;
  return r ? toStored(r) : null;
}

/** GET /apps/:id/config-spec. */
export async function getAppConfigSpec(q: Knex | Knex.Transaction, tenantId: number, appId: number): Promise<StoredAppConfigSpec | null> {
  await specApp(q, tenantId, appId);
  return loadAppConfigSpec(q, tenantId, appId);
}

export interface ImportedAppConfigSpec extends StoredAppConfigSpec {
  warnings: AppConfigSpecWarning[];
  replaced: boolean;
}

/** PUT /apps/:id/config-spec: the file read (strict reader), checked against the app, stored (one per app). */
export async function importAppConfigSpec(trx: Knex.Transaction, tenantId: number, appId: number, userId: number | null, raw: Buffer):
  Promise<ImportedAppConfigSpec> {
  const app = await specApp(trx, tenantId, appId, true);
  let parsed;
  try {
    parsed = parseAppConfigSpec(raw);
  } catch (err) {
    if (err instanceof AppConfigSpecError) {
      throw new AppError(422, `The AppConfig file is refused: ${err.message}`, 'appConfigSpecInvalid', { reason: err.reason ?? err.code });
    }
    throw err;
  }
  if (!specFitsApp(parsed.spec, app.identifier)) {
    throw new AppError(422, 'The AppConfig file describes another app', 'appConfigBundleMismatch', { bundleId: parsed.spec.bundleId, identifier: app.identifier });
  }
  if (Buffer.byteLength(JSON.stringify(parsed.spec), 'utf8') > APP_INTERNAL_LIMITS.configSpecBytes) {
    throw new AppError(422, 'The AppConfig specification is too large once read', 'appConfigSpecInvalid', { reason: 'too_large' });
  }
  const rawSha256 = createHash('sha256').update(raw).digest('hex');
  const existed = !!(await trx('app_config_specs').where({ tenant_id: tenantId, app_id: appId }).first('app_id'));
  const [row] = await trx('app_config_specs')
    .insert({ tenant_id: tenantId, app_id: appId, source: 'appconfig_xml', spec: JSON.stringify(parsed.spec), raw_sha256: rawSha256, created_by: userId, updated_at: trx.fn.now() })
    .onConflict(['tenant_id', 'app_id'])
    .merge(['source', 'spec', 'raw_sha256', 'created_by', 'updated_at'])
    .returning(['spec', 'source', 'raw_sha256', 'updated_at']) as SpecRow[];
  return { ...toStored(row), warnings: parsed.warnings, replaced: existed };
}

/** DELETE /apps/:id/config-spec: 404 appConfigSpecNotFound when there is none. */
export async function removeAppConfigSpec(trx: Knex.Transaction, tenantId: number, appId: number): Promise<void> {
  await specApp(trx, tenantId, appId, true);
  const n = await trx('app_config_specs').where({ tenant_id: tenantId, app_id: appId }).delete();
  if (!n) throw new AppError(404, 'This app has no AppConfig specification', 'appConfigSpecNotFound');
}

/** POST /apps/:id/config/validate: the issues of a configuration against the app's specification (none without one). */
export async function validateAgainstSpec(q: Knex | Knex.Transaction, tenantId: number, appId: number, config: Record<string, JsonValue> | undefined):
  Promise<{ issues: AppConfigIssue[]; hasSpec: boolean }> {
  await specApp(q, tenantId, appId);
  const stored = await loadAppConfigSpec(q, tenantId, appId);
  return { issues: stored ? validateAppConfig(stored.spec, config ?? {}) : [], hasSpec: !!stored };
}

/**
 * The check of the publication (P0-7 §4.5): the configuration of an Apple app assignment against the app's
 * specification, when the app is the tenant's and has one. An error (missing key, type, bounds, pattern, closed
 * list) refuses the batch: 422 appConfigInvalid with details.index and details.issues; the unknown keys are warnings,
 * returned for the preview (assignmentWarnings), never a refusal.
 */
export async function checkAppConfigForPublish(q: Knex | Knex.Transaction, tenantId: number, resourceTenantId: number, appId: number,
  config: unknown, index: number): Promise<void> {
  if (resourceTenantId !== tenantId) return;
  const stored = await loadAppConfigSpec(q, tenantId, appId);
  if (!stored) return;
  const values = config && typeof config === 'object' && !Array.isArray(config) ? config as Record<string, JsonValue> : {};
  const errors = validateAppConfig(stored.spec, values).filter((i) => i.severity === 'error');
  if (errors.length) {
    throw new AppError(422, 'The managed configuration does not follow the AppConfig specification of the app', 'appConfigInvalid',
      { index, appId, issues: errors.slice(0, 50) });
  }
}

/** Does the configuration name keys the app's specification does not know (a warning of the preview)? */
export async function appConfigHasUnknownKeys(q: Knex | Knex.Transaction, tenantId: number, resourceTenantId: number, appId: number,
  config: unknown): Promise<boolean> {
  if (resourceTenantId !== tenantId || !config || typeof config !== 'object' || Array.isArray(config)) return false;
  const stored = await loadAppConfigSpec(q, tenantId, appId);
  return !!stored && validateAppConfig(stored.spec, config as Record<string, JsonValue>).some((i) => i.code === 'unknown_key');
}
