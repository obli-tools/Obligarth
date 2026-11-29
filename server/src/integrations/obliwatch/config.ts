import type { DbActor } from '../../db/context';

// =============================================================================
// Obliwatch integration (brief GTH-01..09; plan §0 F8): the switches of the instance and the constants of the module.
// Plug and play (Obliwatch TODO of 29/11/2026): two platform settings of the console (Settings, platform
// administrators; a write goes through the gate of the settings, restriction tenant.manage_settings), off by default:
//   obliwatch_integration              the integration: off, nothing answers (read API, console consent routes: 404),
//                                      no push, no action request accepted, nothing declared to Obligate.
//   obliwatch_delegation_allow_admin   a user token of Obliwatch whose subject is a platform administrator here is
//                                      accepted (god view on every tenant); off: refused (subject_admin_not_allowed).
// Kept in memory (loaded at boot, refreshed by each write and every hour), read per call: switched without a restart.
// The environment still wins when it is set, for the test beds and an emergency stop: OBLIWATCH_INTEGRATION=on|off,
// OBLIGATE_DELEGATION_ALLOW_ADMIN=true|false (exact values; anything else leaves the setting in charge).
// Obliwatch's URL is not configured here: it is discovered from Obligate's connected apps (app type 'obliwatch'),
// as Obliguard's (security/obliguard.ts), by the push of lot L3.
// =============================================================================

export const OBLIWATCH_INTEGRATION_KEY = 'obliwatch_integration';
export const OBLIWATCH_ALLOW_ADMIN_KEY = 'obliwatch_delegation_allow_admin';

const stored = { integration: false, allowAdmin: false };

/** The stored settings, as the console wrote them (app_config; loaded by modules/obliwatch.ts). */
export function setObliwatchStoredSettings(v: { integration?: boolean; allowAdmin?: boolean }): void {
  if (v.integration !== undefined) stored.integration = v.integration;
  if (v.allowAdmin !== undefined) stored.allowAdmin = v.allowAdmin;
}

export function obliwatchIntegrationEnabled(): boolean {
  // The exact values 'on' / 'off' only: 'ON', ' on' or a quoted value leave the setting in charge.
  const e = process.env.OBLIWATCH_INTEGRATION;
  if (e === 'on') return true;
  if (e === 'off') return false;
  return stored.integration;
}

/** A user token whose subject is a platform administrator of this instance is accepted (auth.ts). */
export function obliwatchAllowPlatformAdmin(): boolean {
  const e = process.env.OBLIGATE_DELEGATION_ALLOW_ADMIN?.trim().toLowerCase();
  if (e === 'true') return true;
  if (e === 'false') return false;
  return stored.allowAdmin;
}

/** Which switches the environment holds (the console then shows them locked). */
export function obliwatchEnvOverrides(): { integration: boolean; allowAdmin: boolean } {
  const e = process.env.OBLIWATCH_INTEGRATION;
  const a = process.env.OBLIGATE_DELEGATION_ALLOW_ADMIN?.trim().toLowerCase();
  return { integration: e === 'on' || e === 'off', allowAdmin: a === 'true' || a === 'false' };
}

/** The app type of Obliwatch at Obligate: the only `azp` (and sub app:<type>) the read API accepts. */
export const OBLIWATCH_APP = 'obliwatch';

/** The database actor of the integration (audit ref i:obliwatch). */
export const OBLIWATCH_ACTOR: DbActor = { type: 'integration', name: 'obliwatch' };

/** Requests per minute and per (calling app, tenant) on the read API (plan §0 F7). */
export const OBLIWATCH_RPM = 60;

/** Body size of the read API's JSON parser (the routes of L5 post small bodies only). */
export const OBLIWATCH_JSON_LIMIT = '64kb';
