import { versionNum, type OsCampaignDeviceState } from '@obligarth/shared';

// =============================================================================
// The state machine of a device in an OS update campaign (P0-8 §4, T5), pure: from the facts the device reported
// (the status of the campaign's declaration, softwareupdate.install-state and failure-reason, its OS version) to its
// state in the campaign and a reason code. Never a text of the device in the reason: a failure reason is kept only
// when it is a bounded code, 'install_failed' otherwise.
//
// Order of the rules:
//   1. updated, excluded, left, ineligible are terminal: never changed here;
//   2. the OS version at or above the target: updated;
//   3. waiting (ring not started, nothing served): unchanged;
//   4. the declaration reported invalid: failed / declaration_invalid;
//   5. install-state failed: failed / <failure-reason code> or install_failed;
//   6. install-state downloading, prepared or installing: that state;
//   7. overdue (computed by the campaign step, T6) and failed stay, except a failed declaration_invalid whose
//      declaration is now reported valid;
//   8. the declaration reported valid or active: acknowledged; install-state none after an installation in progress:
//      acknowledged (the declaration was received);
//   9. otherwise unchanged.
// =============================================================================

export type DeclarationFact = 'valid' | 'active' | 'invalid' | 'unknown';
export const INSTALL_STATES = ['none', 'downloading', 'prepared', 'installing', 'failed'] as const;
export type InstallState = typeof INSTALL_STATES[number];

export interface DeviceStateFacts {
  declarationStatus?: DeclarationFact | null;
  installState?: InstallState | null;
  failureReason?: string | null;
  osVersion: string | null;
  targetVersion: string;
  /** TargetLocalDateTime of the device (YYYY-MM-DDTHH:MM:SS); used by the campaign step (overdue, T6). */
  deadlineLocal?: string | null;
  now?: Date;
}

export interface DeviceStateResult { state: OsCampaignDeviceState; reason: string | null }

export const TERMINAL_DEVICE_STATES: ReadonlySet<OsCampaignDeviceState> = new Set(['updated', 'excluded', 'left', 'ineligible']);
const IN_PROGRESS: ReadonlySet<string> = new Set(['downloading', 'prepared', 'installing']);
/** A reason code the device may give: a plain lower-case code that fits the column (varchar(48), ^[a-z][a-z0-9_]*$). */
const REASON_CODE = /^[a-z][a-z_]{0,47}$/;

/** The failure code kept from what the device reported (a string, or an object with a 'reason' string). */
export function failureCode(raw: unknown): string {
  const v = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>).reason : raw;
  return typeof v === 'string' && REASON_CODE.test(v) ? v : 'install_failed';
}

/** The install state of softwareupdate.install-state (a string, or an object with a 'state' string), null otherwise. */
export function installStateOf(raw: unknown): InstallState | null {
  const v = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>).state : raw;
  return typeof v === 'string' && (INSTALL_STATES as readonly string[]).includes(v) ? v as InstallState : null;
}

/** The fact of a declaration status of management.declarations (valid / active / invalid / unknown). */
export function declarationFact(s: { valid: string | null; active: boolean | null }): DeclarationFact {
  if (s.valid === 'invalid') return 'invalid';
  if (s.valid === 'valid') return s.active === true ? 'active' : 'valid';
  return 'unknown';
}

export function nextDeviceState(current: DeviceStateResult, facts: DeviceStateFacts): DeviceStateResult {
  if (TERMINAL_DEVICE_STATES.has(current.state)) return current;
  const os = versionNum(facts.osVersion);
  const target = versionNum(facts.targetVersion);
  if (os !== null && target !== null && os >= target) return { state: 'updated', reason: null };
  if (current.state === 'waiting') return current;
  const decl = facts.declarationStatus ?? null;
  if (decl === 'invalid') return { state: 'failed', reason: 'declaration_invalid' };
  const install = facts.installState ?? null;
  if (install === 'failed') return { state: 'failed', reason: failureCode(facts.failureReason) };
  if (install && IN_PROGRESS.has(install)) return { state: install as OsCampaignDeviceState, reason: null };
  const accepted = decl === 'valid' || decl === 'active';
  if (current.state === 'overdue') return current;
  if (current.state === 'failed') return accepted && current.reason === 'declaration_invalid' ? { state: 'acknowledged', reason: null } : current;
  if (accepted) return { state: 'acknowledged', reason: null };
  if (install === 'none' && IN_PROGRESS.has(current.state)) return { state: 'acknowledged', reason: null };
  return current;
}
