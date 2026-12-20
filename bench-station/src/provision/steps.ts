import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  BENCH_ERROR_CODES, BENCH_OWNER_MIN_VERSION_CODE, BENCH_STEP_IDS, benchAppInstallCode, benchRolePlan,
  type BenchAppResultCode, type BenchAppsCounter, type BenchAppsPlanAnswer, type BenchPermissionGrantView, type BenchRequiredAppView, type BenchStepId,
} from '../../../shared/src/mdm/bench';
import {
  AGENT_ADMIN, AGENT_PACKAGE, BENCH_AUTHORITY, identityOf, isAgentAdmin, isKnownMdm, isProtectedPackage, parseAccounts, parseBenchLogLine,
  isNeverRemovedPackage, parsePackageList, parsePmUninstall, parseResolvedActivity,
  parseContentCall, parseDumpsysDevicePolicy, parseDumpsysVersion, parseGetprop, parseHiddenMarker, parseInstall, parseListOwners,
  parsePmNewState, parsePmPath, parsePmVersion, parseSetActiveAdmin, parseSetDeviceOwner, parseSetting, parseUsers,
  type AccountsReading, type BenchAnswer, type DeviceIdentity, type PolicyReading,
} from '../adb/parse';
import { type AdbDevice } from '../adb/parse';
import { AdbListError, DeviceGoneError, type AdbResult, type AdbRunner } from '../adb/runner';
import { BenchApiError, type AppsPlanRequest, type BenchApi, type BenchTarget, type PlanAnswer, type ProvisioningState, type StepEntry } from '../benchApi';
import { redact } from '../redact';
import { ensureAppApk, ensureServedApk, signerOfApk, splitFilesOf, type ServedAgent } from './apk';
import { CLOCK_LABELS, HomeScreen, SAMSUNG_LAUNCHER } from './homeScreen';

/**
 * Obligarth bench station — the provisioning sequence of ONE device (lot BANC §6), driven by an AdbRunner and a
 * BenchApi, both injected (the harness runs it against a fake adb and a fake platform).
 *
 *   detect → identify → agent_check → preflight → [plan] → install → role → prepare → configure → wait_enroll →
 *   verify → apps → finalize
 *
 * « Compléter les apps » (lot BANC-A, mode `apps`): a device already enrolled brought back to the bench.
 *
 *   detect → identify → agent_check → [plan apps: the server proves the identity] → apps → finalize
 *
 * The step apps installs by ADB (`adb install -r`, never -t nor -d) the apps the POLICY of the device requires (the
 * list the server decides, GET /v1/provisionings/:id/apps), each one downloaded into apk-cache and checked (size,
 * SHA-256, signer when the store knows it) before its install. A failed app stops neither the others nor the
 * finalization: the outcome stays completed, « with reservations » on the card. A server without these routes (older
 * than lot BANC-A): the step is skipped, without error.
 *
 * 1.0.15, « apps à retirer »: BEFORE any install, the step removes the packages the same answer names beside its list
 * (`removedApps`: the effective agent:removedApp[…] of the device, required wins, decided by the server). One still
 * installed for user 0: `pm uninstall <package>`, then `pm uninstall --user 0 <package>` when Android refuses (a system
 * app) or leaves it (a system app whose update only went). Never the agent, a package the station never removes
 * (isNeverRemovedPackage: those it protects and the parts of the platform a device does not work without), the device
 * owner, an active administrator, the current HOME activity, an app of the install list. A package absent for user 0
 * is nothing to do (idempotent, nothing journaled); a refusal stops neither the others, nor the installs, nor the
 * finalization (« with reservations »). The journal groups the packages by result (one entry per code, 16 names each).
 * A server without the field: nothing to remove.
 *
 * Every step is idempotent and checks its precondition again before acting; a step whose effect has gone (an agent
 * uninstalled meanwhile, the owner lost) is played again. The card's state lives in memory AND can be derived from the
 * device and the server: a run that starts again (same serial, or the station relaunched) identifies the device, asks
 * the server for its open provisioning (409 `open_provisioning` gives its id) and resumes at the first step not done.
 *
 * ┌─ THE RULES THAT MATTER ──────────────────────────────────────────────────┐
 * │ - the station's approval is read live (`requireApproved`, GET /me) before │
 * │   every step that ACTS on the device;                                     │
 * │ - the configuration (the enrollment token) is fetched just before        │
 * │   `configure`, written on the standard input of `adb shell -T`, then      │
 * │   dropped: never an argument on the PC, never in a log, the history or a  │
 * │   step sent to the server;                                                │
 * │ - the agent's signer is the PINNED one, on the served APK and on the     │
 * │   package installed on the device (pulled base.apk), before any           │
 * │   `set-device-owner`; another signer stops, nothing is ever uninstalled;  │
 * │ - after `dpm set-device-owner`, the REAL state is read back, whatever the │
 * │   version: a failure may have removed the administrator (§6.5);          │
 * │ - the steps sent to the server carry codes, counts and account TYPES     │
 * │   only (BenchStepDetail): the raw outputs stay in the card;               │
 * │ - accounts on the device (owner decision of 28/11/2026): the apps that    │
 * │   carry them are disabled (`pm disable-user`) for the time of `dpm        │
 * │   set-device-owner` only, so that AccountManager hides them, then ALWAYS  │
 * │   enabled again (`pm enable`), even on a failure; a marker on the device  │
 * │   lists them first, so that the next run (this station relaunched,        │
 * │   another card) enables them again before anything else. Never the agent, │
 * │   Settings, the system UI, a launcher, an installer (isProtectedPackage). │
 * │ - other MDMs (owner request of 28/11/2026): the known ones the user       │
 * │   installed (isKnownMdm, MobiControl first) are uninstalled before        │
 * │   anything else; one still administrator is disabled first, which makes  │
 * │   Android drop its administrator (seen on a J7, Android 7, 28/11/2026).   │
 * │   A device owner is never touched (only a factory reset removes it).      │
 * └──────────────────────────────────────────────────────────────────────────┘
 */

export type StepStatus = 'pending' | 'running' | 'ok' | 'warn' | 'failed' | 'skipped';
export type CardTone = 'idle' | 'wait' | 'act' | 'hold' | 'ok' | 'warn' | 'bad';
export type Choice = 'recheck' | 'continue_admin' | 'confirm_admin' | 'retry' | 'reissue';

export interface Prompt {
  /** An i18n code: `bench.prompt.<code>` (the page translates). */
  code: string;
  params?: Record<string, string | number>;
  choices: Choice[];
  /** Beep and flash: the technician must act. */
  attention: boolean;
}

export interface RunOptions {
  target?: BenchTarget;
  deviceName?: string | null;
  /** Lot BANC-T §9: the site of the card (null: none). */
  site?: { id: string; code: string; name: string } | null;
  /** Lot BANC-T Q3: the exception D3 decided on the bench. */
  allowLegacyOwner?: boolean;
  choice?: Choice;
  /** Lot BANC-A: « compléter les apps » of a device already enrolled (no target chosen: the server finds the device). */
  mode?: 'provision' | 'apps';
}

/** The progress of the step apps, for the card (lot BANC-A). */
export interface AppsView {
  state: 'running' | 'done' | 'skipped';
  total: number;
  /** The apps handled so far (installed or failed). */
  done: number;
  installed: number;
  /** The app being installed (its label, or its package name). */
  current: string | null;
  failed: Array<{ name: string; code: BenchAppResultCode }>;
  /** The server has no such routes (older than lot BANC-A): the step was skipped. */
  unsupported: boolean;
  /** 1.0.15, the packages to remove before the installs: how many are gone, the one being removed, those Android kept
   *  (a reservation) and those the station never removes (said on the card, no reservation). Package names. */
  removed: number;
  removing: string | null;
  removeFailed: string[];
  removeKept: string[];
}

/** The result of one package to remove (1.0.15; the code of the entry of the step apps that names it, detail: { packages }):
 *  removed (`pm uninstall`), removed for user 0 (a system app), refused by Android, or never removed by the station (a
 *  protected package or the agent / the device owner or an active administrator / an app of the install list). */
export type AppRemoveCode = 'app_removed' | 'app_removed_for_user' | 'app_remove_failed' | 'app_remove_protected' | 'app_remove_admin'
  | 'app_remove_required';
/** 1.0.20, owner request of 20/12/2026: the screen goes to sleep after 3 minutes (screenSettings). */
const SCREEN_OFF_TIMEOUT_MS = 180_000;
/** 1.0.26: the package list unchanged for SETTLE_SAME readings 10 s apart, SETTLE_MAX_POLLS readings at most (6 min). */
const SETTLE_SAME = 6;
const SETTLE_MAX_POLLS = 36;
/** The packages removed in one pass, at most (a policy lists 64 at most). */
const REMOVE_MAX = 64;
/** The package names of one journal entry, at most (the bound of detail.packages of the route). */
const REMOVE_ENTRY_PACKAGES = 16;

function appsView(state: AppsView['state'], unsupported = false): AppsView {
  return { state, total: 0, done: 0, installed: 0, current: null, failed: [], unsupported, removed: 0, removing: null, removeFailed: [], removeKept: [] };
}

/** The steps a « compléter les apps » does not play (the device is enrolled already, its role is kept). */
const APPS_ONLY_SKIPPED: BenchStepId[] = ['preflight', 'install', 'role', 'prepare', 'configure', 'wait_enroll', 'verify'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const PACKAGE_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;
/** A download refused for its rate (429): tried again after Retry-After (60 s at most), 8 times at most. */
const PACKAGE_RETRIES = 8;

/** An item of the list of the server, checked before anything is done with it. */
function validApp(a: BenchRequiredAppView): boolean {
  return !!a && typeof a.packageId === 'string' && UUID_RE.test(a.packageId.toLowerCase())
    && typeof a.packageName === 'string' && a.packageName.length <= 255 && PACKAGE_RE.test(a.packageName)
    && typeof a.sha256 === 'string' && /^[0-9a-f]{64}$/.test(a.sha256)
    && Number.isSafeInteger(a.versionCode) && a.versionCode >= 1 && a.versionCode <= 2_147_483_647
    && Number.isSafeInteger(a.size) && a.size > 0;
}

export interface ProvisionTiming {
  enrollMs: number;
  pollMs: number;
  verifyMs: number;
  stateEvery: number;
}

// 29/11/2026 (field report: 3 minutes were too short, the wait timed out on every phone): 10 minutes to enroll and to verify.
export const DEFAULT_TIMING: ProvisionTiming = { enrollMs: 600_000, pollMs: 3_000, verifyMs: 600_000, stateEvery: 2 };

export interface ProvisionDeps {
  runner: AdbRunner;
  api: BenchApi;
  /** The agent's pinned signer (pins.ts); null refuses every APK. */
  pin: string | null;
  apkCacheDir: string;
  /** GET /me, live: throws GateError when the station is not approved. */
  requireApproved: () => Promise<void>;
  /** Another adb holds the USB device (§5.5)? Consulted on `offline`. */
  adbConflict?: () => Promise<boolean>;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  timing?: Partial<ProvisionTiming>;
  onChange?: () => void;
  /** A finished provisioning (history). */
  onFinished?: (run: ProvisionRun) => void;
}

/** The station is not approved (or no longer): nothing more is done on any device. */
export class GateError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'GateError'; }
}

class Hold extends Error {
  constructor(readonly prompt: Prompt) { super(prompt.code); }
}

class Fail extends Error {
  constructor(readonly code: string, readonly params: Record<string, string | number> = {}) { super(code); }
}

const PKG = AGENT_PACKAGE;
const RUNTIME_PERMISSIONS = [
  'android.permission.READ_PHONE_STATE', 'android.permission.WRITE_EXTERNAL_STORAGE',
  'android.permission.READ_EXTERNAL_STORAGE', 'android.permission.ACCESS_COARSE_LOCATION',
];
const ACCOUNT_TYPE_RE = /^[A-Za-z0-9._:-]{1,64}$/;
const SERVER_ERROR_CODES = new Set<string>(BENCH_ERROR_CODES);
const CONFIG_RE = /^[A-Za-z0-9_-]{16,16384}={0,2}$/;
/** The settling of the administrator's state after dpm (§6.5): a reading every 300 ms, 5 s at most, 1.5 s at least. */
const SETTLE_STEP_MS = 300;
const SETTLE_READS = 16;
const SETTLE_MIN_READS = 5;
/** The marker of the apps disabled to hide accounts (shell-writable, survives the station; removed once they are all
 *  enabled again). */
export const HIDE_MARKER = '/data/local/tmp/obligarth-bench-hidden';
/** AccountManager drops the authenticator of a disabled app on PACKAGE_CHANGED, asynchronously: read every 300 ms, 3 s at
 *  most, before `dpm` (whose answer decides anyway). */
const HIDE_SETTLE_READS = 10;
/** Rounds of apps that take an account type over once its first app is disabled (shared user: Word, Excel, PowerPoint). */
const TAKEOVER_ROUNDS = 6;

/** A local code turned into one the server accepts for a result (BENCH_ERROR_CODES), `internal` otherwise. */
export function serverErrorCode(code: string): string {
  if (SERVER_ERROR_CODES.has(code)) return code;
  switch (code) {
    case 'play_protect': case 'apk_unavailable': return 'install_failed';
    case 'accounts': case 'accounts_hide_refused': case 'accounts_still_seen': case 'accounts_marker_failed':
    case 'extra_users': case 'foreign_owner': case 'profile_owner': return 'owner_blocked';
    case 'not_verified': return 'owner_failed';
    default: return 'internal';
  }
}

export interface Preflight {
  users: number[];
  accounts: AccountsReading;
  policy: PolicyReading;
  agentAdminActive: boolean;
  setupComplete: boolean | null;
}

export interface AgentInstalled {
  versionCode: number;
  signerSha256: string | null;
  adminActive: boolean;
  phase: string | null;
}

/** One device on the bench: its state, its steps, what it waits for. */
export class ProvisionRun {
  readonly steps: Record<BenchStepId, { status: StepStatus; code: string | null }>;
  tone: CardTone = 'idle';
  busy = false;
  prompt: Prompt | null = null;
  /** A non-blocking sentence for the technician (`bench.hint.<code>`). */
  hint: string | null = null;
  outcome: 'open' | 'completed' | 'failed' | 'abandoned' = 'open';
  errorCode: string | null = null;
  errorParams: Record<string, string | number> = {};
  target: BenchTarget | null = null;
  deviceName: string | null = null;
  /** Lot BANC-T §9: the site chosen on the card (null: none, the target's group). */
  site: { id: string; code: string; name: string } | null = null;
  /** Lot BANC-T Q3: the exception D3 decided on the bench (the server audits each use; no bench session since 28/11/2026). */
  allowLegacyOwner = false;
  identity: DeviceIdentity | null = null;
  served: ServedAgent | null = null;
  agent: AgentInstalled | null = null;
  preflight: Preflight | null = null;
  plan: PlanAnswer | null = null;
  /** The role this run aims at now (the plan's, or the administrator after the technician's choice). */
  roleChosen: 'device_owner' | 'device_admin' | null = null;
  /** The owner was set by THIS run (« Rendre l'appareil » may then give the device back, whatever the card's state). */
  ownerSetHere = false;
  /** THIS run launched `dpm set-device-owner` (kept before the reading back: a device unplugged in between and found
   *  owner at the replay was set here). */
  private ownerAttempted = false;
  serverState: ProvisioningState | null = null;
  /** ADB switched off at the end, confirmed only when the agent reports adbEnabled=false (§6.7). */
  adbCut: 'none' | 'pending_agent' = 'none';
  /** Lot BANC-A: a provisioning, or « compléter les apps » of a device already enrolled. */
  mode: 'provision' | 'apps' = 'provision';
  /** Lot BANC-A: the progress of the step apps (null: not reached). */
  apps: AppsView | null = null;
  /** Lot BANC-A: how the server proved the identity of a device brought back for its apps. */
  appsProof: { serialPairs: number; androidId: 'matched' | 'not_comparable' } | null = null;
  /** The result of each app in THIS run (by packageId): an app installed is not installed again when the step resumes. */
  private readonly appResults = new Map<string, BenchAppResultCode>();
  /** 1.0.15: the result of each package to remove in THIS run (by name): one gone still counts when the step resumes,
   *  and an entry is journaled again only when its result changed. */
  private readonly removeResults = new Map<string, AppRemoveCode>();
  /** The apps THIS run disabled to hide accounts and has not enabled again yet (also in HIDE_MARKER on the device). */
  private hidden: string[] = [];
  /** The apps Android refused to disable, or whose accounts it still saw: their accounts block the owner again. */
  private readonly hideRefused = new Set<string>();
  /** Raw outputs, redacted, kept in memory for the « export » (§5.7). Never sent. */
  readonly raw: string[] = [];
  private queue: StepEntry[] = [];
  /** The journal being sent: one sending at a time (the timer of the page and a run may ask together). */
  private flushing: Promise<void> | null = null;
  private confirmations = 0;
  private readonly t: ProvisionTiming;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;

  constructor(readonly serial: string, private readonly d: ProvisionDeps) {
    this.steps = Object.fromEntries(BENCH_STEP_IDS.map((s) => [s, { status: 'pending' as StepStatus, code: null }])) as ProvisionRun['steps'];
    this.t = { ...DEFAULT_TIMING, ...(d.timing ?? {}) };
    this.sleep = d.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.now = d.now ?? Date.now;
  }

  get provisioningId(): string | null { return this.plan?.provisioningId ?? null; }
  /** The counter of the step apps (the history), null when it did not run. */
  appsCounter(): BenchAppsCounter | null {
    const a = this.apps;
    if (!a || a.unsupported || a.state === 'running') return null;
    return { installed: a.installed, total: a.total, failed: a.failed.length };
  }
  /** Entries still to send: none without a provisioning (a plan refused leaves nothing on the server to complete). */
  get pendingSteps(): number { return this.provisioningId ? this.queue.length : 0; }
  /** The apps disabled by this run to hide accounts, not enabled again yet (empty but for an interrupted step role). */
  get accountAppsHidden(): readonly string[] { return this.hidden; }

  // ── adb, through the card ──────────────────────────────────────────────

  private note(args: string[], r: AdbResult): void {
    const line = `$ adb ${args.join(' ')}\n${r.stdout}${r.stderr ? `\n[stderr] ${r.stderr}` : ''}\n[exit ${r.code}${r.timedOut ? ', timeout' : ''}]`;
    this.raw.push(redact(line).slice(0, 8_000));
    if (this.raw.length > 400) this.raw.splice(0, this.raw.length - 400);
  }

  private async sh(argv: string[], timeoutMs?: number): Promise<AdbResult> {
    const r = await this.d.runner.shell(this.serial, argv, { timeoutMs });
    this.note(['shell', ...argv], r);
    return r;
  }

  /** A script on the standard input of `adb shell -T` (it may carry a secret: its echo is redacted, never logged as
   *  such). */
  private async script(lines: string[], label: string, timeoutMs = 60_000): Promise<AdbResult> {
    const r = await this.d.runner.shell(this.serial, [], { stdin: lines.join('\n'), timeoutMs });
    this.note(['shell', '-T', `<${label}>`], r);
    return r;
  }

  private async benchCall(method: 'state' | 'poll' | 'prepare_owner' | 'release'): Promise<BenchAnswer | null> {
    const r = await this.sh(['content', 'call', '--uri', `content://${BENCH_AUTHORITY}`, '--method', method]);
    const parsed = parseContentCall(r.stdout);
    if (parsed) return parsed;
    // The bundle was not printed (older `content`): the diagnostic line of the agent (§7.4).
    const log = await this.sh(['logcat', '-d', '-s', 'ObligarthBench:I']);
    const line = parseBenchLogLine(log.stdout);
    return line ? { ok: null, code: null, phase: line.phase, role: line.role, last: line.last, knox: null, versionCode: null } : null;
  }

  // ── the journal ────────────────────────────────────────────────────────

  private mark(step: BenchStepId, status: StepStatus, code: string | null = null, detail?: StepEntry['detail']): void {
    this.steps[step] = { status, code };
    if (status !== 'pending' && step !== 'detect') {
      const entry: StepEntry = { step, status: status as StepEntry['status'], at: this.d.api.nowIso(), ...(code ? { code } : {}), ...(detail ? { detail } : {}) };
      const last = this.queue[this.queue.length - 1];
      // « Revérifier », Play Protect again…: one entry with its attempt, not a pile (§6.8).
      if (last && last.step === entry.step && last.status === entry.status && last.code === entry.code) {
        last.at = entry.at;
        last.detail = { ...(entry.detail ?? {}), attempt: Math.min(1000, (last.detail?.attempt ?? 1) + 1) };
      } else {
        this.queue.push(entry);
      }
    }
    this.d.onChange?.();
  }

  /** An entry of the journal as it is (one per app of the step apps: never merged with the previous one). */
  private journal(entry: StepEntry): void {
    this.queue.push(entry);
  }

  /** Sends the journal in order; stops at the first failure (sent again later), never blocks the sequence. One sending
   *  at a time: a second call gets the one under way (an entry is never sent twice nor dropped unsent). */
  flush(): Promise<void> {
    if (this.flushing) return this.flushing;
    const p = this.flushQueue().finally(() => { if (this.flushing === p) this.flushing = null; });
    this.flushing = p;
    return p;
  }

  private async flushQueue(): Promise<void> {
    const id = this.provisioningId;
    if (!id) return;
    while (this.queue.length > 0) {
      try {
        await this.d.api.step(id, this.queue[0]);
        this.queue.shift();
      } catch (err) {
        // A refused entry (400) is dropped: it would block the queue forever.
        if (err instanceof BenchApiError && err.status === 400) { this.queue.shift(); continue; }
        return;
      }
    }
  }

  private done(step: BenchStepId): boolean {
    const s = this.steps[step].status;
    return s === 'ok' || s === 'warn' || s === 'skipped';
  }

  // ── the run ────────────────────────────────────────────────────────────

  /** Runs (or resumes) the sequence until it ends, holds for the technician, or fails. Never throws for a device or
   *  platform reason: the card says it. */
  async run(opts: RunOptions = {}): Promise<void> {
    if (this.busy) throw new Error('busy');
    if (this.outcome !== 'open') return;
    this.busy = true;
    this.tone = 'act';
    this.prompt = null;
    this.hint = null;
    if (!this.plan) {
      if (opts.target) this.target = opts.target;
      if (opts.deviceName !== undefined) this.deviceName = opts.deviceName ? opts.deviceName.trim().slice(0, 100) || null : null;
      if (opts.site !== undefined) this.site = opts.site;
      if (opts.allowLegacyOwner !== undefined) this.allowLegacyOwner = opts.allowLegacyOwner;
      if (opts.mode !== undefined) this.mode = opts.mode;
    }
    this.d.onChange?.();
    try {
      await this.sequence(opts.choice ?? null);
    } catch (err) {
      await this.settle(err);
    } finally {
      for (const s of BENCH_STEP_IDS) if (this.steps[s].status === 'running') this.steps[s] = { status: 'pending', code: null };
      if (this.apps) { this.apps.current = null; this.apps.removing = null; }
      await this.screenRestore();
      this.busy = false;
      await this.flush().catch(() => undefined);
      this.d.onChange?.();
    }
  }

  private async settle(err: unknown): Promise<void> {
    if (err instanceof Hold) {
      this.prompt = err.prompt;
      this.tone = 'hold';
      return;
    }
    if (err instanceof DeviceGoneError) {
      this.prompt = { code: 'device_gone', choices: ['retry'], attention: true };
      this.tone = 'hold';
      return;
    }
    if (err instanceof GateError) {
      this.prompt = { code: 'station_refused', params: { reason: err.code }, choices: ['retry'], attention: true };
      this.tone = 'hold';
      return;
    }
    if (err instanceof BenchApiError) {
      if (err.code === 'station_refused') {
        this.prompt = { code: 'station_refused', params: { reason: String(err.details?.stationCode ?? '') }, choices: ['retry'], attention: true };
        this.tone = 'hold';
        return;
      }
      // The token quota of the station (§3.5): its own sentence, never « server unreachable ».
      if (err.code === 'rate_limited' || err.status === 429) {
        this.prompt = { code: 'rate_limited', choices: ['retry'], attention: true };
        this.tone = 'hold';
        return;
      }
      if (err.code === 'server_unreachable' || err.code === 'redirected' || err.status >= 500) {
        this.prompt = { code: err.code === 'redirected' ? 'redirected' : 'server_unreachable', choices: ['retry'], attention: true };
        this.tone = 'hold';
        return;
      }
      await this.fail(err.code);
      return;
    }
    if (err instanceof Fail) {
      await this.fail(err.code, err.params);
      return;
    }
    await this.fail('internal', { detail: err instanceof Error ? redact(err.message).slice(0, 120) : 'error' });
  }

  private async fail(code: string, params: Record<string, string | number> = {}): Promise<void> {
    this.outcome = 'failed';
    this.errorCode = code;
    this.errorParams = params;
    this.tone = 'bad';
    this.prompt = null;
    const id = this.provisioningId;
    if (id && !['completed', 'failed', 'abandoned', 'expired'].includes(this.serverState?.state ?? '')) {
      await this.flush().catch(() => undefined);
      try { await this.d.api.result(id, { outcome: 'failed', errorCode: serverErrorCode(code) }); } catch { /* the server expires it */ }
    }
    this.d.onFinished?.(this);
  }

  /** « Abandonner » (an open provisioning closed as abandoned) or « Rendre l'appareil » (any state): `release` gives
   *  back a device whose owner this run set and whose agent is not enrolled (agent 1.4.0, the shell-only bench channel;
   *  the agent refuses it once enrolled). */
  async abandon(release = false): Promise<{ released: boolean | null }> {
    if (this.busy) throw new Error('busy');
    let released: boolean | null = null;
    // Apps left disabled by an interrupted step role: enabled again first (otherwise the marker on the device makes the
    // next run on this device do it).
    if (this.hidden.length) {
      try { await this.restoreHidden(); } catch { /* the device is gone or refused: the marker stays */ }
    }
    if (release && this.ownerSetHere && (this.served?.versionCode ?? 0) >= BENCH_OWNER_MIN_VERSION_CODE) {
      try {
        await this.d.requireApproved();
        const a = await this.benchCall('release');
        released = a?.ok === true;
      } catch {
        released = false;
      }
    }
    const id = this.provisioningId;
    if (id && this.outcome === 'open') {
      await this.flush().catch(() => undefined);
      try { await this.d.api.result(id, { outcome: 'abandoned' }); } catch { /* expires by itself */ }
    }
    if (this.outcome === 'open') {
      this.outcome = 'abandoned';
      this.tone = 'warn';
      this.prompt = null;
      this.d.onFinished?.(this);
    }
    this.d.onChange?.();
    return { released };
  }

  private async sequence(choice: Choice | null): Promise<void> {
    if (this.mode === 'apps') { await this.appsSequence(); return; }
    if (!this.target) throw new Hold({ code: 'choose_target', choices: [], attention: false });
    await this.d.requireApproved();
    if (choice === 'continue_admin' || choice === 'confirm_admin') this.chooseAdmin(choice);
    // « Revérifier »: the technician changed their mind (an account removed…): the owner again, unless the fallback was
    // confirmed for good (twice on Android 15+).
    if (choice === 'recheck') this.resetFallback();
    if (choice === 'reissue') {
      this.steps.configure = { status: 'pending', code: null };
      this.steps.wait_enroll = { status: 'pending', code: null };
    }
    await this.detect();
    await this.identify();
    await this.screenSettings();
    // Before anything else: apps an earlier run left disabled (unplugged, station relaunched) are enabled again.
    await this.restoreHidden();
    // Owner request of 28/11/2026: the other MDMs go first, before the agent is even looked at.
    await this.removeOtherMdms();
    await this.agentCheck();
    if (!this.done('preflight') || choice === 'recheck' || !this.preflight) await this.readPreflight();
    if (!this.plan) await this.planProvisioning();
    // The open provisioning found again is a « compléter les apps » (lot BANC-A): it goes on as such.
    if (this.plan!.kind === 'apps') { this.mode = 'apps'; await this.appsTail(); return; }
    await this.flush();
    this.ownerDecision();
    // The journal goes to the server after every step (what could not be sent is sent at the next one).
    await this.install();
    await this.flush();
    await this.role();
    await this.flush();
    if (!this.done('prepare')) { await this.prepare(); await this.flush(); }
    if (!this.done('configure')) { await this.configure(); await this.flush(); }
    if (this.plan!.kind === 'new' && !this.done('wait_enroll')) await this.waitEnroll();
    else if (this.plan!.kind === 'convert') this.mark('wait_enroll', 'skipped', 'convert');
    await this.flush();
    if (!this.done('verify')) await this.verify();
    await this.flush();
    if (!this.done('apps')) await this.installApps();
    await this.applyGrants();
    await this.arrangeHome();
    await this.finalize();
  }

  /** « Compléter les apps » (lot BANC-A): the device and its agent read again, the identity proven to the server (which
   *  finds the device in a target of the station), then the apps and the finalization. Nothing else is done to the
   *  device: no token, no role, no setting but the ADB cut of the target. */
  private async appsSequence(): Promise<void> {
    await this.d.requireApproved();
    await this.detect();
    await this.identify();
    await this.screenSettings();
    await this.restoreHidden();
    await this.removeOtherMdms();
    await this.agentCheck();
    if (!this.agent) throw new Fail('apps_agent_absent');
    if (!this.plan) await this.planApps();
    await this.appsTail();
  }

  private async appsTail(): Promise<void> {
    for (const s of APPS_ONLY_SKIPPED) if (this.steps[s].status === 'pending') this.steps[s] = { status: 'skipped', code: 'apps_only' };
    this.d.onChange?.();
    await this.flush();
    if (!this.done('apps')) await this.installApps();
    await this.applyGrants();
    await this.arrangeHome();
    await this.finalize();
  }

  // ── detect, identify ───────────────────────────────────────────────────

  /** `adb devices`, read twice before a conclusion: a failed reading (adb restarting, a time-out under load) is never
   *  « unplugged »: it holds on `adb_server`. */
  private async listDevices(): Promise<AdbDevice[]> {
    try {
      return await this.d.runner.devices();
    } catch (err) {
      if (!(err instanceof AdbListError)) throw err;
      await this.sleep(1_000);
      try {
        return await this.d.runner.devices();
      } catch (again) {
        if (!(again instanceof AdbListError)) throw again;
        this.mark('detect', 'failed', 'adb_server');
        throw new Hold({ code: 'adb_server', choices: ['retry'], attention: true });
      }
    }
  }

  private async detect(): Promise<void> {
    this.mark('detect', 'running');
    let dev = (await this.listDevices()).find((x) => x.serial === this.serial);
    // Absent once: read again a second later before concluding « unplugged ».
    if (!dev) {
      await this.sleep(1_000);
      dev = (await this.listDevices()).find((x) => x.serial === this.serial);
    }
    if (!dev) throw new DeviceGoneError(this.serial, 'absent');
    if (dev.state === 'unauthorized' || dev.state === 'authorizing') {
      this.mark('detect', 'failed', 'device_unauthorized');
      throw new Hold({ code: 'device_unauthorized', choices: ['retry'], attention: true });
    }
    if (dev.state !== 'device') {
      const conflict = this.d.adbConflict ? await this.d.adbConflict().catch(() => false) : false;
      const code = conflict ? 'adb_conflict' : 'device_offline';
      this.mark('detect', 'failed', code);
      throw new Hold({ code, choices: ['retry'], attention: true });
    }
    this.mark('detect', 'ok');
  }

  private async identify(): Promise<void> {
    this.mark('identify', 'running');
    const props = parseGetprop((await this.sh(['getprop'])).stdout);
    const id = identityOf(props);
    if (!id.adbSerial) id.adbSerial = /^[A-Za-z0-9._:-]{1,64}$/.test(this.serial) ? this.serial : null;
    if (!id.adbSerial) throw new Fail('internal', { detail: 'serial' });
    // The same serial as the card, or this is another device on the same plug.
    if (this.identity && this.identity.adbSerial !== id.adbSerial) throw new Fail('device_gone');
    this.identity = id;
    if (id.sdkInt < 24) {
      this.mark('identify', 'failed', 'unsupported_sdk', { sdk: id.sdkInt });
      throw new Fail('unsupported_sdk', { sdk: id.sdkInt });
    }
    const setup = parseSetting((await this.sh(['settings', 'get', 'secure', 'user_setup_complete'])).stdout);
    const warn = setup !== '1' ? 'setup_incomplete' : !/samsung/i.test(id.manufacturer) ? 'not_samsung' : null;
    this.mark('identify', warn ? 'warn' : 'ok', warn, { sdk: id.sdkInt });
    this.setupComplete = setup === null ? null : setup === '1';
  }

  private setupComplete: boolean | null = null;

  // ── other MDMs (owner request of 28/11/2026) ───────────────────────────

  /**
   * The known MDMs the user installed (isKnownMdm) are uninstalled, journaled on the step preflight (mdm_removed, or
   * mdm_remove_failed / mdm_owner_kept with the package). `pm uninstall` refuses an app that is still an active
   * administrator (DELETE_FAILED_DEVICE_POLICY_MANAGER) and `dpm remove-active-admin` refuses any admin but a test one:
   * the app is disabled first (`pm disable-user`), Android then drops its administrator, and the uninstall goes
   * through. The device owner is left (foreign_owner, later). A failure never stops the card: it is journaled and the
   * sequence goes on as before this step existed; an app disabled but not uninstalled stays disabled (a dead MDM).
   */
  private async removeOtherMdms(): Promise<void> {
    const found = parsePackageList((await this.sh(['pm', 'list', 'packages', '-3'])).stdout).filter(isKnownMdm).slice(0, 16);
    if (!found.length) return;
    const policy = await this.readPolicy();
    for (const pkg of found) {
      const entry = (status: 'ok' | 'warn' | 'failed', code: string): void =>
        this.journal({ step: 'preflight', status, at: this.d.api.nowIso(), code, detail: { packages: [pkg] } });
      if (policy.deviceOwner === pkg) { entry('warn', 'mdm_owner_kept'); continue; }
      let r = await this.sh(['pm', 'uninstall', pkg]);
      if (!parsePmUninstall(`${r.stdout}\n${r.stderr}`)) {
        const d = await this.sh(['pm', 'disable-user', '--user', '0', pkg]);
        if (parsePmNewState(`${d.stdout}\n${d.stderr}`, pkg) === 'disabled') {
          // Android drops the administrator of a disabled app asynchronously: read until it is gone (5 s at most).
          for (let i = 0; i < HIDE_SETTLE_READS; i++) {
            if (!(await this.readPolicy()).activeAdmins.some((c) => c.startsWith(`${pkg}/`))) break;
            await this.sleep(SETTLE_STEP_MS);
          }
          r = await this.sh(['pm', 'uninstall', pkg]);
        }
      }
      entry(parsePmUninstall(`${r.stdout}\n${r.stderr}`) ? 'ok' : 'failed', parsePmUninstall(`${r.stdout}\n${r.stderr}`) ? 'mdm_removed' : 'mdm_remove_failed');
    }
    this.d.onChange?.();
  }

  // ── agent_check ────────────────────────────────────────────────────────

  private async installedVersion(): Promise<number | null> {
    const pkg = PKG;
    if ((this.identity?.sdkInt ?? 0) >= 28) {
      const v = parsePmVersion((await this.sh(['pm', 'list', 'packages', '--show-versioncode', pkg])).stdout, pkg);
      if (v !== null) return v;
      const listed = await this.sh(['pm', 'list', 'packages', pkg]);
      if (!new RegExp(`^package:${pkg.replace(/\./g, '\\.')}\\s*$`, 'm').test(listed.stdout)) return null;
    }
    return parseDumpsysVersion((await this.sh(['dumpsys', 'package', pkg])).stdout);
  }

  /** The signer of the package INSTALLED on the device: `pm path`, `adb pull` of base.apk, read here (§6.3). */
  private async installedSigner(): Promise<string | null> {
    const path = parsePmPath((await this.sh(['pm', 'path', PKG])).stdout);
    if (!path) return null;
    const dir = mkdtempSync(join(tmpdir(), 'obligarth-bench-apk-'));
    try {
      const local = join(dir, 'base.apk');
      const r = await this.d.runner.pull(this.serial, path, local);
      this.note(['pull', path, '<tmp>'], r);
      if (r.code !== 0) return null;
      return await signerOfApk(local);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  private async agentCheck(): Promise<void> {
    this.mark('agent_check', 'running');
    if (!this.served) {
      try {
        this.served = await this.d.api.agent();
      } catch (err) {
        if (err instanceof BenchApiError && err.code === 'apk_unavailable') {
          this.mark('agent_check', 'failed', 'apk_unavailable');
          throw new Fail('apk_unavailable');
        }
        throw err;
      }
    }
    const version = await this.installedVersion();
    if (version === null) {
      this.agent = null;
      this.mark('agent_check', 'ok', 'agent_absent');
      return;
    }
    if (version > this.served.versionCode) {
      this.mark('agent_check', 'failed', 'agent_downgrade', { versionCode: version });
      throw new Fail('agent_downgrade', { installed: version, served: this.served.versionCode });
    }
    const signer = await this.installedSigner();
    if (signer === null || signer !== this.d.pin) {
      this.mark('agent_check', 'failed', 'agent_foreign_signer', { versionCode: version });
      throw new Fail('agent_foreign_signer');
    }
    // 30/11/2026: an agent older than 1.4.0 has no bench channel, so its phase is unknown and the server took an active
    // administrator for an agent « enrolled elsewhere » (agent_already_enrolled), even one never enrolled (pushed by
    // MobiControl, phase NEW). Ours (its signer checked above): updated first to the served agent (`adb install -r` keeps
    // its data and its administrator), then its real phase read by the channel; the plan decides on it.
    let current = version;
    if (version < BENCH_OWNER_MIN_VERSION_CODE && this.served.versionCode >= BENCH_OWNER_MIN_VERSION_CODE) {
      this.raw.push(redact(`[agent_check] agent ${version} without bench channel: updated to ${this.served.versionCode} before the plan`));
      await this.install();
      current = (await this.installedVersion()) ?? version;
    }
    let phase: string | null = null;
    if (current >= BENCH_OWNER_MIN_VERSION_CODE) phase = (await this.benchCall('state'))?.phase ?? null;
    const policy = await this.readPolicy();
    this.agent = { versionCode: current, signerSha256: signer, adminActive: policy.agentAdminActive, phase };
    this.mark('agent_check', 'ok', 'agent_present', { versionCode: current });
  }

  // ── preflight ──────────────────────────────────────────────────────────

  private async readPolicy(): Promise<PolicyReading & { agentAdminActive: boolean }> {
    const reading = parseDumpsysDevicePolicy((await this.sh(['dumpsys', 'device_policy'])).stdout);
    if ((this.identity?.sdkInt ?? 0) >= 31) {
      const lo = parseListOwners((await this.sh(['cmd', 'device_policy', 'list-owners'])).stdout);
      if (lo.understood) { reading.deviceOwner = lo.deviceOwner; reading.profileOwners = lo.profileOwners; }
    }
    return { ...reading, agentAdminActive: reading.activeAdmins.some(isAgentAdmin) };
  }

  private async readPreflight(): Promise<void> {
    this.mark('preflight', 'running');
    const users = parseUsers((await this.sh(['pm', 'list', 'users'])).stdout);
    const accounts = parseAccounts((await this.sh(['dumpsys', 'account'])).stdout);
    const policy = await this.readPolicy();
    this.preflight = { users, accounts, policy, agentAdminActive: policy.agentAdminActive, setupComplete: this.setupComplete };
    if (this.agent) this.agent.adminActive = policy.agentAdminActive;
    const blockers = this.blockers();
    const hide = policy.deviceOwner !== PKG && accounts.count > 0 && !blockers.length;
    this.mark('preflight', blockers.length ? 'warn' : 'ok', blockers.length ? 'owner_blocked' : (policy.deviceOwner === PKG ? 'owner_already' : hide ? 'owner_possible_accounts' : 'owner_possible'), {
      counts: { users: users.length || 1, accounts: accounts.count, profile_owners: policy.profileOwners },
      accountTypes: accounts.types.filter((t) => ACCOUNT_TYPE_RE.test(t)).slice(0, 16),
    });
  }

  /** What keeps the agent from becoming the owner now (AOSP preconditions, §6.3); none when it already is. */
  blockers(): string[] {
    const p = this.preflight;
    if (!p) return [];
    if (p.policy.deviceOwner === PKG) return [];
    const b: string[] = [];
    // Accounts block only when they cannot be hidden for the time of dpm (owner decision of 28/11/2026).
    if (p.accounts.count > 0 && this.accountApps() === null) b.push('accounts');
    if (p.users.length > 1) b.push('extra_users');
    if (p.policy.deviceOwner && p.policy.deviceOwner !== PKG) b.push('foreign_owner');
    if (p.policy.profileOwners > 0) b.push('profile_owner');
    return b;
  }

  /**
   * The apps to disable for the time of `dpm set-device-owner` so that AccountManager hides the accounts of the device
   * (owner decision of 28/11/2026): the package of the authenticator of each account type, read by `dumpsys account`.
   * [] without account; null when the accounts cannot be hidden: an account whose type or app is unknown, an app the
   * station never disables (isProtectedPackage), an app Android refused to disable or whose accounts it still saw.
   */
  accountApps(): string[] | null {
    const a = this.preflight?.accounts;
    if (!a || a.count === 0) return [];
    if (!a.complete || a.types.length === 0) return null;
    const apps = new Set<string>();
    for (const type of a.types) {
      const pkg = a.owners[type];
      if (!pkg || !PACKAGE_RE.test(pkg) || pkg.length > 128 || isProtectedPackage(pkg) || this.hideRefused.has(pkg)) return null;
      apps.add(pkg);
    }
    return apps.size > 16 ? null : [...apps].sort();
  }

  // ── plan ───────────────────────────────────────────────────────────────

  private async planProvisioning(): Promise<void> {
    const id = this.identity!;
    const p = this.preflight!;
    const t = this.target!;
    try {
      this.plan = await this.d.api.plan({
        tenantId: t.tenantId, groupId: t.groupId,
        ...(this.site ? { siteId: this.site.id } : {}),
        ...(this.allowLegacyOwner ? { allowLegacyOwner: true } : {}),
        device: { adbSerial: id.adbSerial!, hwSerial: id.hwSerial, model: id.model, manufacturer: id.manufacturer, sdkInt: id.sdkInt, osRelease: id.osRelease, oneUi: id.oneUi },
        agentInstalled: this.agent ? { versionCode: this.agent.versionCode, signerSha256: this.agent.signerSha256, adminActive: this.agent.adminActive, phase: this.agent.phase } : null,
        deviceName: this.deviceName,
        preflight: {
          users: p.users.length || 1, accounts: p.accounts.count, accountTypes: p.accounts.types.filter((x) => /^[A-Za-z0-9._-]{1,64}$/.test(x)).slice(0, 32),
          deviceOwner: p.policy.deviceOwner, profileOwners: p.policy.profileOwners, agentAdminActive: p.agentAdminActive, setupComplete: p.setupComplete,
        },
      });
    } catch (err) {
      if (err instanceof BenchApiError && err.code === 'open_provisioning' && typeof err.details?.provisioningId === 'string') {
        await this.resumeOpen(String(err.details.provisioningId));
        return;
      }
      // Lot BANC-T §9: the name taken meanwhile in the site (another card, the console), the site no longer the target's:
      // nothing was planned, the card goes back to the choice (the page reads the site again).
      if (err instanceof BenchApiError && err.code === 'name_taken') {
        const suggested = typeof err.details?.suggestedName === 'string' ? err.details.suggestedName.slice(0, 100) : '';
        throw new Hold({ code: 'name_taken', params: { name: this.deviceName ?? '', suggestedName: suggested }, choices: [], attention: true });
      }
      if (err instanceof BenchApiError && err.code === 'site_refused') {
        throw new Hold({ code: 'site_refused', choices: [], attention: true });
      }
      if (err instanceof BenchApiError && ['target_refused', 'device_outside_target', 'agent_already_enrolled', 'agent_too_old'].includes(err.code)) {
        throw new Fail(err.code);
      }
      throw err;
    }
    if (this.plan.deviceName) this.deviceName = this.plan.deviceName;
    if (this.plan.warnings.includes('name_taken') || this.plan.warnings.includes('identity_conflict')) this.hint = this.plan.warnings[0];
    this.roleChosen = this.plan.roleTarget;
    if (this.plan.kind === 'convert') this.serverState = await this.d.api.provisioning(this.plan.provisioningId);
  }

  /** The open provisioning of this station for this serial: same role rule as the server (benchRolePlan, shared). It is
   *  resumed AS IT WAS PLANNED (lot BANC-T): its name, its site and its exception D3 replace those of the new card,
   *  which the card then shows (hint resumed_earlier when they differ); an older server gives none of them. */
  private async resumeOpen(id: string): Promise<void> {
    const st = await this.d.api.provisioning(id);
    this.serverState = st;
    const t = this.target!;
    let differs = false;
    if (st.deviceName !== undefined) {
      differs ||= (st.deviceName ?? null) !== (this.deviceName ?? null);
      this.deviceName = st.deviceName ?? null;
    }
    if (st.site !== undefined) {
      differs ||= (st.site?.id ?? null) !== (this.site?.id ?? null);
      this.site = st.site ?? null;
    }
    if (st.legacyOwnerBench !== undefined) this.allowLegacyOwner = st.legacyOwnerBench;
    const rp = benchRolePlan(t.rolePolicy, this.identity!.sdkInt, this.served?.versionCode ?? 0, t.allowLegacyOwner || this.allowLegacyOwner);
    // The server's role target when it gives it (the plan's), the local rule otherwise.
    const roleTarget = st.roleTarget ?? rp.target;
    differs ||= st.roleTarget !== undefined && st.roleTarget !== rp.target;
    this.plan = {
      provisioningId: id, kind: st.kind, roleTarget, fallbackAllowed: rp.fallbackAllowed,
      fallbackConfirm: rp.fallbackConfirm, deviceName: this.deviceName, warnings: [],
    };
    this.roleChosen = this.roleChosen ?? roleTarget;
    this.hint = differs ? 'resumed_earlier' : 'resumed';
    // A « compléter les apps » (lot BANC-A) goes on under ITS target (the ADB cut of the finalization), not the card's.
    if (st.kind === 'apps') this.target = (await this.completionTarget(st)) ?? this.target;
    if (st.state === 'enrolled') {
      if (st.kind === 'new') { this.steps.configure = { status: 'ok', code: 'resumed' }; this.steps.wait_enroll = { status: 'ok', code: 'resumed' }; }
    }
  }

  // ── the role decision ──────────────────────────────────────────────────

  private chooseAdmin(choice: Choice): void {
    if (!this.plan || !this.plan.fallbackAllowed) return;
    if (choice === 'confirm_admin') this.confirmations = 2;
    else this.confirmations = Math.max(this.confirmations, 1);
    if (!this.plan.fallbackConfirm || this.confirmations >= 2) {
      this.roleChosen = 'device_admin';
      this.steps.role = { status: 'pending', code: null };
    }
  }

  /** Back to the plan's role after « Revérifier »: a fallback confirmed only once (Android 15+) is forgotten, and so is
   *  one without a second confirmation; only a fallback confirmed twice stays. */
  private resetFallback(): void {
    if (!this.plan) return;
    if (!this.plan.fallbackConfirm || this.confirmations < 2) {
      this.confirmations = 0;
      this.roleChosen = this.plan.roleTarget;
    }
    if (this.roleChosen === 'device_owner' && !this.done('role')) this.steps.role = { status: 'pending', code: null };
  }

  private ownerDecision(): void {
    if (this.roleChosen !== 'device_owner') return;
    const plan = this.plan!;
    // « Continuer en administrateur » on Android 15+: a second confirmation (Knox is restricted to an administrator).
    if (plan.fallbackAllowed && this.confirmations === 1 && plan.fallbackConfirm) {
      throw new Hold({ code: 'confirm_admin_sdk35', choices: ['confirm_admin', 'recheck'], attention: true });
    }
    const b = this.blockers();
    if (b.length === 0) return;
    throw new Hold({
      code: 'owner_blocked',
      params: { blockers: b.join(','), types: this.preflight!.accounts.types.join(', '), owners: Object.entries(this.preflight!.accounts.owners).map(([k, v]) => `${k}=${v}`).join(', ') },
      choices: plan.fallbackAllowed ? ['recheck', 'continue_admin'] : ['recheck'],
      attention: true,
    });
  }

  // ── install ────────────────────────────────────────────────────────────

  /**
   * 1.0.18 (owner request of 20/12/2026): Play Protect asks the technician to confirm an APK pushed by ADB (« Analyser
   * l'application ? », « Installer quand même ») on a phone whose setup is done. Its « Vérifier les applis via USB »
   * (global verifier_verify_adb_installs) is turned off and the sending of unknown apps for analysis declined (global
   * package_verifier_user_consent -1) before the first install of the run, never put back: ADB is the bench's only
   * installer, a device owner's later installs go through its own sessions. A refusal of the shell changes nothing
   * (the hold play_protect stays the fallback).
   */
  private verifierQuieted = false;
  private async quietVerifier(): Promise<void> {
    if (this.verifierQuieted) return;
    this.verifierQuieted = true;
    await this.sh(['settings', 'put', 'global', 'verifier_verify_adb_installs', '0']);
    await this.sh(['settings', 'put', 'global', 'package_verifier_user_consent', '-1']);
  }

  private async install(): Promise<void> {
    const served = this.served!;
    const current = await this.installedVersion();
    if (current !== null && current >= served.versionCode) {
      if (current > served.versionCode) throw new Fail('agent_downgrade');
      this.mark('install', 'skipped', 'up_to_date', { versionCode: current });
      return;
    }
    await this.d.requireApproved();
    this.mark('install', 'running');
    const apk = await ensureServedApk(this.d.apkCacheDir, served, this.d.pin, (dest) => this.d.api.downloadApk(served.sha256, dest));
    if (!apk.ok) {
      this.mark('install', 'failed', 'apk_mismatch');
      throw new Fail('apk_mismatch', { reason: apk.reason });
    }
    await this.quietVerifier();
    const r = await this.d.runner.install(this.serial, apk.file, ['-r']);
    this.note(['install', '-r', '<agent.apk>'], r);
    const v = r.timedOut ? { ok: false as const, code: 'play_protect' as const, reason: 'timeout' } : parseInstall(`${r.stdout}\n${r.stderr}`);
    if (v.ok) {
      this.mark('install', 'ok', 'installed', { versionCode: served.versionCode });
      this.agent = { versionCode: served.versionCode, signerSha256: this.d.pin, adminActive: this.agent?.adminActive ?? false, phase: this.agent?.phase ?? null };
      return;
    }
    if (v.code === 'play_protect') {
      this.mark('install', 'warn', 'play_protect');
      throw new Hold({ code: 'play_protect', choices: ['retry'], attention: true });
    }
    if (v.code === 'install_restricted') {
      this.mark('install', 'failed', 'install_restricted');
      throw new Hold({ code: 'install_restricted', choices: ['retry'], attention: true });
    }
    this.mark('install', 'failed', v.code);
    throw new Fail(v.code, { reason: v.reason });
  }

  // ── role ───────────────────────────────────────────────────────────────

  private async agentKnoxLicensed(): Promise<boolean> {
    const vc = this.agent?.versionCode ?? 0;
    if (vc < BENCH_OWNER_MIN_VERSION_CODE) return false;
    return (await this.benchCall('state'))?.knox === 'licensed';
  }

  /**
   * The state of the administrator once settled: DPMS removes an administrator asynchronously (it stays listed until
   * its DEVICE_ADMIN_DISABLED broadcast is done), so a reading right after `dpm` may still show it. Read every 300 ms
   * for 5 s at most, until two consecutive readings agree after 1.5 s at least (counted in readings, not by the clock).
   */
  private async settledPolicy(): Promise<PolicyReading & { agentAdminActive: boolean }> {
    let prev = await this.readPolicy();
    for (let i = 1; i <= SETTLE_READS; i++) {
      await this.sleep(SETTLE_STEP_MS);
      const cur = await this.readPolicy();
      if (i >= SETTLE_MIN_READS && cur.agentAdminActive === prev.agentAdminActive && cur.deviceOwner === prev.deviceOwner) return cur;
      prev = cur;
    }
    return prev;
  }

  private async setActiveAdmin(): Promise<boolean> {
    for (let attempt = 0; ; attempt++) {
      const r = await this.sh(['dpm', 'set-active-admin', '--user', '0', AGENT_ADMIN]);
      // « Trying to set an admin which is being removed »: the removal of a failed set-device-owner is not over yet.
      if (/being removed/i.test(`${r.stdout}\n${r.stderr}`) && attempt < 5) { await this.settledPolicy(); continue; }
      const policy = await this.settledPolicy();
      // The output says it; the reading back decides.
      if (!parseSetActiveAdmin(r.stdout) && !policy.agentAdminActive) return false;
      return policy.agentAdminActive;
    }
  }

  private async role(): Promise<void> {
    // Right before the role: the signer of what is REALLY installed, again (§6.4).
    const signer = await this.installedSigner();
    if (signer === null || signer !== this.d.pin) {
      this.mark('role', 'failed', 'agent_foreign_signer');
      throw new Fail('agent_foreign_signer');
    }
    const policy = await this.readPolicy();
    if (this.roleChosen === 'device_admin') {
      if (policy.agentAdminActive) { this.mark('role', 'ok', 'admin_already'); return; }
      await this.d.requireApproved();
      this.mark('role', 'running');
      if (!(await this.setActiveAdmin())) {
        this.mark('role', 'failed', 'admin_failed');
        throw new Fail('admin_failed');
      }
      this.mark('role', 'ok', 'admin_set');
      return;
    }
    if (policy.deviceOwner === PKG) {
      // Set by this run before an interruption (unplugged between dpm and the reading back): still this run's owner.
      if (this.ownerAttempted) this.ownerSetHere = true;
      this.mark('role', 'ok', 'owner_already');
      return;
    }
    // The preconditions, once more, right before (§6.3: the technician may have added an account meanwhile).
    await this.readPreflight();
    this.ownerDecision();
    await this.d.requireApproved();
    this.mark('role', 'running');
    const wasAdmin = policy.agentAdminActive;
    const knox = wasAdmin ? await this.agentKnoxLicensed() : false;
    if (wasAdmin && (this.agent?.versionCode ?? 0) >= BENCH_OWNER_MIN_VERSION_CODE) {
      // The Knox lock of the administrator (setAdminRemovable(false), every agent 1.3.0 under licence) can break the
      // administrator's removal dpm does: lifted first, by the agent, for 30 minutes.
      const prep = await this.prepareOwner();
      if (prep?.ok !== true) {
        this.mark('role', 'failed', 'owner_failed', { code: 'prepare_owner' });
        throw new Fail('owner_failed', { detail: 'prepare_owner' });
      }
    }
    // The accounts hidden for the time of dpm only (owner decision of 28/11/2026): their apps disabled right before,
    // ALWAYS enabled again right after, whatever happened (a refusal, an exception, the device unplugged: then at the
    // next run, from the memory of this card or the marker on the device).
    const hide = this.accountApps() ?? [];
    let out!: AdbResult;
    try {
      if (hide.length) await this.hideAccounts(hide);
      this.ownerAttempted = true;
      out = await this.sh(['dpm', 'set-device-owner', AGENT_ADMIN], 60_000);
    } finally {
      if (this.hidden.length) await this.restoreHidden();
    }
    const verdict = parseSetDeviceOwner(`${out.stdout}\n${out.stderr}`);
    // The reading back decides (§6.5): an owner set whose output was lost (time-out, another wording) is a success; a
    // failure is read once the administrator's state has settled (its removal by DPMS is asynchronous).
    let after = await this.readPolicy();
    if (after.deviceOwner !== PKG) after = await this.settledPolicy();
    if (after.deviceOwner === PKG) {
      this.ownerSetHere = true;
      this.mark('role', 'ok', 'owner_set', hide.length ? { counts: { account_apps: hide.length } } : undefined);
      if (hide.length) this.hint = 'accounts_restored';
      return;
    }
    // Failed: read the REAL state back; restore the administrator only when it was there or the fallback is the plan.
    // Android still saw accounts with their apps disabled: the workaround does not apply to this device (blocked again).
    if (!verdict.ok && verdict.code === 'accounts' && hide.length) for (const pkg of hide) this.hideRefused.add(pkg);
    const code = verdict.ok ? 'owner_failed' : verdict.code === 'accounts' && hide.length ? 'accounts_still_seen' : verdict.code;
    if (!after.agentAdminActive && wasAdmin) {
      if (!(await this.setActiveAdmin())) {
        this.mark('role', 'failed', 'admin_lost');
        throw new Fail('admin_lost');
      }
      if (knox) {
        await this.benchCall('poll');
        this.mark('role', 'warn', 'knox_reactivation');
        if (this.plan?.kind === 'convert') await this.waitKnoxLicensed();
      }
    }
    this.mark('role', 'failed', code);
    const blockers = code === 'accounts_still_seen' ? 'accounts_still_seen,accounts' : code;
    if (this.plan?.fallbackAllowed) {
      throw new Hold({
        code: code === 'owner_failed' ? 'owner_failed' : 'owner_blocked',
        params: { blockers, ...(code.startsWith('accounts') ? this.accountParams() : {}) }, choices: ['recheck', 'continue_admin'], attention: true,
      });
    }
    throw new Fail(code === 'owner_failed' ? 'owner_failed' : 'owner_blocked', { blockers });
  }

  /** The account types and the apps that carry them, for the prompt (never a name). */
  private accountParams(): { types: string; owners: string } {
    const a = this.preflight!.accounts;
    return { types: a.types.join(', '), owners: Object.entries(a.owners).map(([k, v]) => `${k}=${v}`).join(', ') };
  }

  // ── accounts hidden for the time of dpm (owner decision of 28/11/2026) ──

  /** Writes HIDE_MARKER (the apps about to be disabled) and reads it back: true only when the device holds that list. */
  private async writeMarker(apps: string[]): Promise<boolean> {
    // Package names only (PACKAGE_RE): nothing to quote but the list itself.
    if (!apps.every((p) => PACKAGE_RE.test(p))) return false;
    await this.script([`echo '${apps.join(' ')}' > ${HIDE_MARKER}`], 'hide_marker', 15_000);
    const back = await this.sh(['cat', HIDE_MARKER]);
    return back.code === 0 && parseHiddenMarker(back.stdout).join(' ') === [...apps].sort().join(' ');
  }

  /**
   * `pm disable-user --user 0 <app>` for each app that carries accounts, the marker written first (a station that dies
   * past this point leaves the device telling what to enable again). An app is counted as hidden BEFORE its command (an
   * answer lost is enabled again all the same). A refusal (Samsung may refuse the shell) stops: the caller's `finally`
   * enables again what was disabled, and the card falls back to « owner blocked » (administrator offered as before).
   */
  private async hideAccounts(apps: string[]): Promise<void> {
    const a = this.preflight!.accounts;
    if (!(await this.writeMarker(apps))) throw this.hideFailed('accounts_marker_failed');
    await this.disableForAccounts(apps, a.owners);
    // 28/11/2026 (field, a J7 with Word, Excel and PowerPoint): an account type several apps carry (one shared user)
    // is taken over by another of them once the first is disabled. That one is disabled too (marker first), at most
    // TAKEOVER_ROUNDS rounds; an app the station never disables, or too many: left as is, dpm then says accounts_still_seen.
    const types = new Set(a.types);
    for (let round = 0; round < TAKEOVER_ROUNDS; round++) {
      const owners = parseAccounts((await this.sh(['dumpsys', 'account'])).stdout).owners;
      const next = [...new Set(Object.entries(owners).filter(([t, p]) => types.has(t) && !this.hidden.includes(p)).map(([, p]) => p))].sort();
      if (!next.length) return;
      if (this.hidden.length + next.length > 16
        || next.some((p) => !PACKAGE_RE.test(p) || p.length > 128 || isProtectedPackage(p) || this.hideRefused.has(p))) return;
      if (!(await this.writeMarker([...this.hidden, ...next]))) throw this.hideFailed('accounts_marker_failed');
      await this.disableForAccounts(next, owners);
    }
  }

  /** Disables [apps] (counted as hidden before the command), journaled with the account types [owners] gives them; a
   *  refusal stops (hideFailed); then waits until AccountManager no longer registers their authenticators. */
  private async disableForAccounts(apps: string[], owners: Record<string, string>): Promise<void> {
    const a = this.preflight!.accounts;
    for (const pkg of apps) {
      this.hidden.push(pkg);
      const r = await this.sh(['pm', 'disable-user', '--user', '0', pkg]);
      const ok = parsePmNewState(`${r.stdout}\n${r.stderr}`, pkg) === 'disabled';
      const types = a.types.filter((t) => owners[t] === pkg && ACCOUNT_TYPE_RE.test(t)).slice(0, 16);
      this.journal({
        step: 'role', status: ok ? 'warn' : 'failed', at: this.d.api.nowIso(), code: ok ? 'account_app_disabled' : 'account_app_disable_refused',
        detail: { packages: [pkg], ...(types.length ? { accountTypes: types } : {}) },
      });
      if (!ok) {
        // Refused for sure (an exception printed, a non-zero exit): nothing to enable again for this one.
        if (r.code !== 0 && !r.timedOut && /Exception|Error|refused|not allowed|cannot/i.test(`${r.stdout}\n${r.stderr}`)) this.hidden = this.hidden.filter((x) => x !== pkg);
        this.hideRefused.add(pkg);
        throw this.hideFailed('accounts_hide_refused');
      }
    }
    this.d.onChange?.();
    // AccountManager drops the authenticators of disabled apps asynchronously: read until none of them is registered.
    for (let i = 0; i < HIDE_SETTLE_READS; i++) {
      const seen = Object.values(parseAccounts((await this.sh(['dumpsys', 'account'])).stdout).owners);
      if (!apps.some((p) => seen.includes(p))) break;
      await this.sleep(SETTLE_STEP_MS);
    }
  }

  /** The workaround did not apply: the role failed, « owner blocked » with the reason, the administrator offered as for
   *  any blocked owner (or only « Revérifier » when the target requires the owner). */
  private hideFailed(reason: 'accounts_hide_refused' | 'accounts_marker_failed'): Hold {
    this.mark('role', 'failed', reason);
    return new Hold({
      code: 'owner_blocked', params: { blockers: `${reason},accounts`, ...this.accountParams() },
      choices: this.plan?.fallbackAllowed ? ['recheck', 'continue_admin'] : ['recheck'], attention: true,
    });
  }

  /**
   * Enables again (`pm enable`) the apps disabled to hide accounts: this run's, and those HIDE_MARKER lists on the device
   * (a station relaunched, another card, an earlier run unplugged). Run before anything else at each run, and right
   * after dpm. An app Android does not enable again holds the card (Retry, nothing else done meanwhile) with the marker
   * kept: GMS is never left disabled silently. Not gated by the station's approval: it only undoes the station's own act.
   */
  private async restoreHidden(): Promise<void> {
    const read = await this.sh(['cat', HIDE_MARKER]);
    // An app this run knows Android refused to disable (so never disabled) is left as it is.
    const marker = (read.code === 0 ? parseHiddenMarker(read.stdout) : []).filter((p) => this.hidden.includes(p) || !this.hideRefused.has(p));
    const todo = [...new Set([...this.hidden, ...marker])].sort();
    if (todo.length === 0) return;
    const left: string[] = [];
    for (const pkg of todo) {
      const r = await this.sh(['pm', 'enable', pkg]);
      const text = `${r.stdout}\n${r.stderr}`;
      // An app uninstalled meanwhile has nothing left disabled.
      const ok = parsePmNewState(text, pkg) === 'enabled' || /Unknown package/i.test(text);
      this.journal({ step: 'role', status: ok ? 'ok' : 'failed', at: this.d.api.nowIso(), code: ok ? 'account_app_enabled' : 'account_app_enable_failed', detail: { packages: [pkg] } });
      if (!ok) left.push(pkg);
    }
    this.hidden = left;
    this.d.onChange?.();
    if (left.length) {
      await this.writeMarker(left).catch(() => false);
      throw new Hold({ code: 'accounts_restore_failed', params: { apps: left.join(', ') }, choices: ['retry'], attention: true });
    }
    await this.sh(['rm', '-f', HIDE_MARKER]);
  }

  /**
   * prepare_owner. An agent already enrolled (kind convert) lifts its lock only while the server allows it (an open
   * conversion of this device, told at its poll): on `not_authorized`, a poll is asked and the call made again, for
   * 60 s at most.
   */
  private async prepareOwner(): Promise<BenchAnswer | null> {
    let prep = await this.benchCall('prepare_owner');
    // 12 tries 5 s apart (60 s), counted in tries: the poll of the agent runs at most every 10 s.
    for (let i = 0; i < 12 && prep?.code === 'not_authorized' && this.plan?.kind === 'convert'; i++) {
      await this.benchCall('poll');
      await this.sleep(Math.max(this.t.pollMs, 5_000));
      prep = await this.benchCall('prepare_owner');
    }
    return prep;
  }

  private async waitKnoxLicensed(): Promise<void> {
    const deadline = this.now() + this.t.verifyMs;
    while (this.now() < deadline) {
      const st = await this.d.api.provisioning(this.plan!.provisioningId).catch(() => null);
      if (st?.agent?.knoxState === 'licensed') { this.mark('role', 'warn', 'knox_reactivated'); return; }
      await this.sleep(this.t.pollMs);
    }
  }

  // ── prepare ────────────────────────────────────────────────────────────

  private async prepare(): Promise<void> {
    await this.d.requireApproved();
    this.mark('prepare', 'running');
    const sdk = this.identity!.sdkInt;
    const cmds: string[][] = [['dumpsys', 'deviceidle', 'whitelist', `+${PKG}`]];
    if (sdk >= 28) cmds.push(['cmd', 'appops', 'set', PKG, 'RUN_ANY_IN_BACKGROUND', 'allow']);
    for (const p of RUNTIME_PERMISSIONS) cmds.push(['pm', 'grant', PKG, p]);
    if (sdk >= 33) cmds.push(['pm', 'grant', PKG, 'android.permission.POST_NOTIFICATIONS']);
    // Every role (1.5.1): the owner's kiosk draws its « back to the kiosk » button over the apps of the tiles, and an
    // owner cannot grant itself this permission on Android 7 to 8.1.
    cmds.push(['appops', 'set', PKG, 'SYSTEM_ALERT_WINDOW', 'allow']);
    // 29/11/2026 (field reports): a former MDM leaves the automatic time off and the clock in 2016; TLS then refuses the
    // server's certificate (« Unacceptable certificate ») and the enrollment never ends. The network time again.
    cmds.push(['settings', 'put', 'global', 'auto_time', '1'], ['settings', 'put', 'global', 'auto_time_zone', '1']);
    if (this.roleChosen === 'device_admin') {
      if (sdk <= 25) cmds.push(['settings', 'put', 'secure', 'install_non_market_apps', '1']);
      else cmds.push(['appops', 'set', PKG, 'REQUEST_INSTALL_PACKAGES', 'allow']);
    }
    let failed = 0;
    for (const c of cmds) {
      const r = await this.sh(c);
      if (r.code !== 0 || /Exception|Error|Unknown/i.test(r.stdout + r.stderr)) failed++;
    }
    // The clock (29/11/2026): forced to the network time and checked against this PC's before the enrollment.
    const clockOk = await this.forceClock();
    if (!clockOk) { this.mark('prepare', 'warn', 'clock_wrong', { counts: { commands: cmds.length, failed } }); return; }
    this.mark('prepare', failed ? 'warn' : 'ok', failed ? 'partial' : null, { counts: { commands: cmds.length, failed } });
  }

  /** The phone's clock within 10 minutes of this PC's: auto_time switched off and on again (a fresh network time),
   *  then read every 5 s for a minute. An unreadable date decides nothing (true). */
  private async forceClock(): Promise<boolean> {
    const skew = async (): Promise<number | null> => {
      const r = await this.sh(['date', '+%s']);
      const s = Number((r.stdout || '').trim());
      return r.code === 0 && Number.isFinite(s) && s > 0 ? Math.abs(s * 1000 - Date.now()) : null;
    };
    const first = await skew();
    if (first === null || first < 600_000) return true;
    await this.sh(['settings', 'put', 'global', 'auto_time', '0']);
    await this.sh(['settings', 'put', 'global', 'auto_time', '1']);
    await this.sh(['settings', 'put', 'global', 'auto_time_zone', '1']);
    for (let i = 0; i < 12; i++) {
      await this.sleep(5_000);
      const s = await skew();
      if (s === null || s < 600_000) return true;
    }
    return false;
  }

  // ── configure (the secret) ─────────────────────────────────────────────

  private async configure(): Promise<void> {
    const plan = this.plan!;
    await this.d.requireApproved();
    this.mark('configure', 'running');
    if (plan.kind === 'convert') {
      // Already enrolled: no token. A cycle, so that the agent reports deviceOwner=true (§6.5).
      await this.benchCall('poll');
      this.mark('configure', 'ok', 'convert_poll');
      return;
    }
    let config: string;
    try {
      config = (await this.d.api.token(plan.provisioningId)).config;
    } catch (err) {
      if (err instanceof BenchApiError && err.code === 'bad_state') {
        this.serverState = await this.d.api.provisioning(plan.provisioningId);
        if (this.serverState.state === 'enrolled') { this.mark('configure', 'ok', 'resumed'); this.mark('wait_enroll', 'ok', 'resumed'); return; }
      }
      throw err;
    }
    if (!CONFIG_RE.test(config)) { config = ''; throw new Fail('configure_failed', { detail: 'config' }); }
    const legacy = (this.agent?.versionCode ?? this.served!.versionCode) < BENCH_OWNER_MIN_VERSION_CODE;
    const line = legacy
      ? `am start -n ${PKG}/.SetupActivity -a ${PKG}.action.ACTIVATE_ADMIN --es config '${config}'`
      : `content call --uri content://${BENCH_AUTHORITY} --method import --arg '${config}'`;
    let r: AdbResult;
    try {
      r = await this.script(['input keyevent KEYCODE_WAKEUP', line], 'configure');
    } finally {
      config = '';
    }
    if ((this.identity?.sdkInt ?? 0) >= 34) this.hint = 'old_android_dialog';
    if (legacy) {
      if (r.code !== 0 || /Error|Exception/.test(r.stdout + r.stderr)) { this.mark('configure', 'failed', 'configure_failed'); throw new Fail('configure_failed'); }
      this.mark('configure', 'ok', 'activity_started');
      return;
    }
    const ans = parseContentCall(r.stdout) ?? (await this.benchCall('state'));
    if (ans?.ok === true || (ans?.ok === null && ans.phase === 'CONFIGURED')) { this.mark('configure', 'ok', 'configured'); return; }
    const code = ans?.code ?? null;
    if (code === 'already_enrolled' || ans?.phase === 'ENROLLED') { this.mark('configure', 'failed', 'agent_already_enrolled'); throw new Fail('agent_already_enrolled'); }
    this.mark('configure', 'failed', 'configure_failed', code ? { code: code.toLowerCase().slice(0, 48) } : undefined);
    throw new Fail('configure_failed', { detail: code ?? 'unknown' });
  }

  // ── « compléter les apps »: the plan (lot BANC-A) ───────────────────────

  /**
   * POST /v1/provisionings/apps: what the bench reads of the device, the server proves its identity with (the serials
   * against what the agent declared, the Android ID below Android 8, the API level; apps.service.ts). The Android ID is
   * read by the shell and sent, never written to the card's log nor shown. The bench channel of the agent (1.4.0+) must
   * say ENROLLED when it answers: another phase is not a device to complete.
   */
  private async planApps(): Promise<void> {
    const id = this.identity!;
    const read = await this.d.runner.shell(this.serial, ['settings', 'get', 'secure', 'android_id']);
    this.note(['shell', 'settings', 'get', 'secure', 'android_id'], { ...read, stdout: '<android_id read, not logged>' });
    const raw = parseSetting(read.stdout);
    const androidId = raw && /^[0-9a-fA-F]{1,32}$/.test(raw) ? raw.toLowerCase() : null;
    let agent: AppsPlanRequest['agent'] = null;
    if ((this.agent?.versionCode ?? 0) >= BENCH_OWNER_MIN_VERSION_CODE) {
      const a = await this.benchCall('state');
      if (a && a.phase !== null) {
        if (a.phase !== 'ENROLLED') throw new Fail('apps_not_enrolled');
        const role = a.role === 'OWNER' || a.role === 'ADMIN' ? a.role : 'NONE';
        const vc = typeof a.versionCode === 'number' && Number.isSafeInteger(a.versionCode) && a.versionCode > 0 ? a.versionCode : this.agent!.versionCode;
        agent = { phase: 'ENROLLED', role, versionCode: vc };
      }
    }
    let answer: BenchAppsPlanAnswer;
    try {
      answer = await this.d.api.planApps({
        device: { adbSerial: id.adbSerial!, hwSerial: id.hwSerial, model: id.model, manufacturer: id.manufacturer, sdkInt: id.sdkInt, osRelease: id.osRelease, oneUi: id.oneUi },
        androidId, agent,
      });
    } catch (err) {
      if (err instanceof BenchApiError) {
        if (err.code === 'open_provisioning' && typeof err.details?.provisioningId === 'string') { await this.resumeApps(String(err.details.provisioningId)); return; }
        // A server older than lot BANC-A: no such route.
        if (err.status === 404 && err.code === 'not_found') throw new Fail('apps_unsupported');
        if (['device_not_found', 'identity_ambiguous', 'identity_mismatch', 'target_refused'].includes(err.code)) throw new Fail(err.code);
      }
      throw err;
    }
    this.plan = {
      provisioningId: answer.provisioningId, kind: 'apps', roleTarget: answer.roleTarget, fallbackAllowed: false, fallbackConfirm: false,
      deviceName: answer.deviceName, existingDeviceUuid: answer.deviceUuid, warnings: [],
    };
    this.roleChosen = answer.roleTarget;
    this.deviceName = answer.deviceName;
    this.site = answer.site;
    this.appsProof = answer.proof;
    this.target = await this.targetOf(answer.tenantId, answer.groupId, answer.tenantName);
  }

  /** The target of the station a completion was planned in (its ADB cut at the end), never the card's choice; unknown
   *  here (removed meanwhile, or not given by the server): ADB is kept. */
  private async targetOf(tenantId: number, groupId: number, tenantName: string): Promise<BenchTarget> {
    const all = await this.d.api.targets().catch(() => [] as BenchTarget[]);
    return all.find((t) => t.tenantId === tenantId && t.groupId === groupId) ?? {
      tenantId, tenantName, groupId, groupPath: '', rolePolicy: 'owner_preferred', allowLegacyOwner: false, namePrefix: null, disableDevOptions: false,
    };
  }

  /** The target of an open completion found again (its tenant and group from the server's state; null when it gives
   *  none). */
  private async completionTarget(st: ProvisioningState): Promise<BenchTarget | null> {
    return typeof st.tenantId === 'number' && typeof st.groupId === 'number' ? this.targetOf(st.tenantId, st.groupId, '') : null;
  }

  /** A « compléter les apps » of this device still open on this station: resumed. Another kind is resumed by Start. */
  private async resumeApps(id: string): Promise<void> {
    const st = await this.d.api.provisioning(id);
    if (st.kind !== 'apps' || st.state !== 'enrolled') throw new Fail('apps_open_provisioning');
    this.serverState = st;
    const role = st.roleTarget ?? (st.agent?.deviceOwner ? 'device_owner' : 'device_admin');
    this.plan = { provisioningId: id, kind: 'apps', roleTarget: role, fallbackAllowed: false, fallbackConfirm: false, deviceName: st.deviceName ?? null, warnings: [] };
    this.roleChosen = role;
    this.deviceName = st.deviceName ?? null;
    this.site = st.site ?? null;
    this.target = await this.completionTarget(st);
    this.hint = 'resumed';
  }

  // ── apps (lot BANC-A) ──────────────────────────────────────────────────

  /**
   * The required apps of the device, installed by ADB. The list is the server's (missing or older on the device, the
   * privacy profile and the restriction matrix applied); each app: downloaded and checked (ensureAppApk), `adb install
   * -r`, its result journaled ({step: apps, status, code: app_*, detail: {packageId, versionCode}}); then one summary
   * with the counts. A failed app goes on to the next one; the summary is `warn`, the finalization still runs.
   */
  private async installApps(): Promise<void> {
    const id = this.plan!.provisioningId;
    await this.d.requireApproved();
    // Running on the card only: an older server would refuse the step (its journal is sent once the list is known).
    this.steps.apps = { status: 'running', code: null };
    this.d.onChange?.();
    let list: BenchRequiredAppView[];
    // 1.0.15: the packages to remove, beside the list (null: a server before the field, or a platform without appsList).
    let toRemove: string[] | null = null;
    try {
      if (this.d.api.appsList) ({ apps: list, removedApps: toRemove, labels: this.appLabels = [] } = await this.d.api.appsList(id));
      else list = await this.d.api.requiredApps(id);
    } catch (err) {
      if (err instanceof BenchApiError) {
        // A server older than lot BANC-A (no such route): skipped without error, nothing journaled (it would refuse it).
        if (err.status === 404 && err.code === 'not_found') {
          this.apps = appsView('skipped', true);
          this.steps.apps = { status: 'skipped', code: 'apps_unsupported' };
          this.d.onChange?.();
          return;
        }
        // The device is no longer one the server lists apps for (moved outside the target…): the finalization decides.
        if (['not_enrolled', 'device_outside_target', 'target_refused'].includes(err.code)) {
          this.apps = appsView('skipped');
          this.mark('apps', 'warn', err.code);
          this.hint = 'apps_not_listed';
          return;
        }
      }
      throw err;
    }
    const seen = new Set<string>();
    const apps = (Array.isArray(list) ? list : []).filter((a) => {
      if (!validApp(a) || seen.has(a.packageId.toLowerCase())) return false;
      seen.add(a.packageId.toLowerCase());
      return true;
    });
    // Resumed (a device unplugged mid-way…): the apps THIS run installed are no longer listed (the inventory holds them);
    // they still count in « Apps n/N ».
    const earlier = [...this.appResults].filter(([pid, c]) => c === 'app_installed' && !seen.has(pid)).length;
    const view: AppsView = { ...appsView('running'), total: apps.length + earlier, done: earlier, installed: earlier };
    this.apps = view;
    this.d.onChange?.();
    // BEFORE any install (1.0.15): the packages to remove (1.0.26: again before the Home screen, see arrangeHome).
    this.removeListed = toRemove;
    this.removeInstalls = apps;
    await this.removeApps(view, toRemove, apps);
    if (apps.length === 0 && earlier === 0 && view.removed === 0 && view.removeFailed.length === 0) {
      view.state = 'done';
      this.mark('apps', 'skipped', 'apps_none', { counts: { installed: 0, total: 0, failed: 0 } });
      return;
    }
    for (const app of apps) {
      const packageId = app.packageId.toLowerCase();
      const name = String(app.label ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 100) || app.packageName;
      let code = this.appResults.get(packageId);
      if (code !== 'app_installed') {
        view.current = name;
        this.d.onChange?.();
        // Never the agent itself by this path: its signer is the pinned one, checked by the steps install and role.
        const own = app.packageName === PKG;
        if (own) {
          code = 'app_unavailable';
        } else {
          await this.d.requireApproved();
          // A temporary failure of the download (apk.ts, downloadIsTemporary) holds the run: the step stays to do, the apps
          // already installed are kept (appResults), Retry resumes here.
          code = await this.installApp(id, app);
        }
        this.appResults.set(packageId, code);
        this.journal({
          step: 'apps', status: code === 'app_installed' ? 'ok' : own ? 'skipped' : 'failed', at: this.d.api.nowIso(), code,
          detail: { packageId, versionCode: app.versionCode },
        });
        await this.flush();
      }
      view.done++;
      if (code !== 'app_installed') this.appsFailedPkgs.add(app.packageName);
      if (code === 'app_installed') view.installed++;
      else view.failed.push({ name, code });
      this.d.onChange?.();
    }
    await this.pinShortcuts(apps);
    view.current = null;
    view.state = 'done';
    const failed = view.failed.length;
    // The counter of the history stays the installs' (benchAppsCounter); the removals beside it, only when there were some.
    const left = view.removeFailed.length;
    const counts = { installed: view.installed, total: view.total, failed, ...(view.removed || left ? { removed: view.removed, remove_failed: left } : {}) };
    const code = failed ? 'apps_partial' : left ? 'apps_remove_partial' : view.total ? 'apps_installed' : 'apps_removed';
    this.mark('apps', failed || left ? 'warn' : 'ok', code, { counts });
  }

  private pinned = new Set<string>();
  /** 1.0.17, the Home screen shortcut: an installed required app that declares the activity `<package>.action.PIN_SHORTCUT`
   *  is started through it once the apps are in place (the app asks its launcher to pin it). Best effort: nothing
   *  journaled, never a reservation; once per package and per card. */
  private async pinShortcuts(apps: BenchRequiredAppView[]): Promise<void> {
    let samsung: boolean | null = null;
    for (const app of apps) {
      const pkg = app.packageName;
      if (this.pinned.has(pkg) || this.appResults.get(app.packageId.toLowerCase()) !== 'app_installed' || !PACKAGE_RE.test(pkg)) continue;
      const action = `${pkg}.action.PIN_SHORTCUT`;
      try {
        const r = await this.sh(['cmd', 'package', 'resolve-activity', '--brief', '-a', action, pkg]);
        const lines = r.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        const component = lines[lines.length - 1] ?? '';
        if (r.code !== 0 || r.timedOut || parseResolvedActivity(r.stdout) !== pkg || !/^[A-Za-z0-9_.]+\/[A-Za-z0-9_.$]+$/.test(component)) continue;
        this.pinned.add(pkg);
        // 1.0.20: One UI puts a pinned shortcut on its second page; its icon is dragged onto the first one instead
        // (arrangeHome), by the label of the app.
        if (samsung === null) samsung = await this.samsungLauncherPresent();
        const label = String(app.label ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 100);
        if (samsung) {
          if (label && !this.homeLabels.includes(label)) this.homeLabels.push(label);
          continue;
        }
        await this.sh(['input', 'keyevent', 'KEYCODE_WAKEUP']);
        await this.sh(['wm', 'dismiss-keyguard']);
        await this.sh(['input', 'keyevent', 'KEYCODE_HOME']);
        const s = await this.sh(['am', 'start', '-n', component, '-a', action]);
        this.note(['shell', 'am', 'start', '-n', component, '-a', action], s);
      } catch (err) {
        if (err instanceof DeviceGoneError) throw err;
        this.raw.push(redact(`[apps] ${pkg}: shortcut not asked (${err instanceof Error ? err.message.slice(0, 80) : 'error'})`));
      }
    }
  }

  /** The labels dragged onto the first page of a Samsung Home screen (pinShortcuts), the Clock after them. */
  private homeLabels: string[] = [];
  /** 1.0.20: the name of every required app of the device (the server's, beside the list): those the agent installed
   *  before the list was asked are not in it, their icons are placed all the same (arrangeHome). */
  private appLabels: Array<{ packageName: string; label: string }> = [];
  private homeArranged = false;
  /** 1.0.26: the packages to remove and the installs of the step apps, for the second removal before the Home screen. */
  private removeListed: string[] | null = null;
  private removeInstalls: BenchRequiredAppView[] = [];
  /** The packages the bench failed to install in this card (not waited for by waitRequiredApps). */
  private appsFailedPkgs = new Set<string>();
  private stayOnSet = false;

  /**
   * 1.0.20, owner requests of 20/12/2026: the screen goes to sleep after 3 minutes (the A17 come with 30 s); and while
   * the card runs, the screen stays on as long as the device is plugged in (the lock code the agent sets would stop the
   * Home screen arranged at the end), put back to « never » by screenRestore (finalize, before the ADB cut, and at the
   * end of every run: a hold or a failure leaves nothing on). Best effort.
   */
  private async screenSettings(): Promise<void> {
    try {
      await this.sh(['settings', 'put', 'system', 'screen_off_timeout', String(SCREEN_OFF_TIMEOUT_MS)]);
      const r = await this.sh(['settings', 'put', 'global', 'stay_on_while_plugged_in', '7']);
      this.stayOnSet = r.code === 0 && !r.timedOut;
    } catch (err) {
      if (err instanceof DeviceGoneError) throw err;
    }
  }

  private async screenRestore(): Promise<void> {
    if (!this.stayOnSet) return;
    this.stayOnSet = false;
    try {
      await this.sh(['settings', 'put', 'global', 'stay_on_while_plugged_in', '0']);
    } catch {
      /* the device is gone: it sleeps once unplugged anyway, and the next run puts it back */
    }
  }

  /** 1.0.20 (homeScreen.ts): the Home screen of a Samsung arranged, then the notifications of the preparation cleared;
   *  once per card, best effort, written in the raw log only. */
  private async arrangeHome(): Promise<void> {
    if (this.homeArranged) return;
    this.homeArranged = true;
    try {
      await this.waitRequiredApps();
      // 1.0.26 (A17 of 20/12/2026): Samsung installs its own apps for minutes after the initial setup (greyed icons in
      // the Apps screen, then their notifications), some of them to remove: the list settled first, removed again.
      await this.waitSettled();
      if (this.apps && this.removeListed) await this.removeApps(this.apps, this.removeListed, this.removeInstalls, true);
      const home = new HomeScreen({
        sh: (argv, timeoutMs) => this.d.runner.shell(this.serial, argv, { timeoutMs }),
        sleep: this.sleep,
        log: (line) => { this.raw.push(redact(line).slice(0, 400)); if (this.raw.length > 400) this.raw.splice(0, this.raw.length - 400); },
      });
      if (!(await this.samsungLauncherPresent()) || !(await this.samsungHomeNow())) {
        // Another launcher (or the agent's kiosk): no gesture on it; the notifications all the same.
        const cleared = await home.clearOnly();
        this.raw.push(`[home] not the Samsung Home screen: notifications ${cleared ? 'cleared' : 'left'}`);
        return;
      }
      // The required apps not in the list (already on the device: installed by the agent, or earlier) that declare the
      // shortcut: their icons too. resolve-activity answers only for a package installed.
      for (const { packageName: pkg, label: raw } of this.appLabels.slice(0, 50)) {
        if (this.pinned.has(pkg) || !PACKAGE_RE.test(pkg)) continue;
        this.pinned.add(pkg);
        const label = String(raw).replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 100);
        const r = await this.sh(['cmd', 'package', 'resolve-activity', '--brief', '-a', `${pkg}.action.PIN_SHORTCUT`, pkg]);
        if (r.code === 0 && !r.timedOut && parseResolvedActivity(r.stdout) === pkg && label && !this.homeLabels.includes(label)) this.homeLabels.push(label);
      }
      const labels = [...this.homeLabels, CLOCK_LABELS[0]];
      this.raw.push(redact(`[home] first page asked: ${labels.join(', ')}`).slice(0, 400));
      const r = await home.arrange(labels);
      this.raw.push(`[home] first page: ${r.placed.join(', ') || 'nothing placed'}; clock widget ${r.widget ? 'yes' : 'no'}; notifications ${r.notifications ? 'cleared' : 'left'}`);
      // The last notifications (the policy applied meanwhile): cleared once more just before the end.
      await this.sleep(10_000);
      const again = await home.clearOnly();
      this.raw.push(`[home] notifications cleared again: ${again ? 'yes' : 'none left'}`);
    } catch (err) {
      if (err instanceof DeviceGoneError) throw err;
      this.raw.push(redact(`[home] not arranged (${err instanceof Error ? err.message.slice(0, 80) : 'error'})`));
    }
  }

  /** `pm list packages --user 0 <package>` (the argument is a filter): is exactly this package installed FOR USER 0?
   *  Without --user, Android 11+ lists the packages of every user: one removed for user 0 but kept by a second user or
   *  a profile (Secure Folder, Dual Messenger) would still be listed, a false refusal. null when the device did not
   *  answer the listing (nothing is concluded from it). */
  private async packageListed(pkg: string): Promise<boolean | null> {
    const r = await this.sh(['pm', 'list', 'packages', '--user', '0', pkg]);
    return r.code === 0 && !r.timedOut ? parsePackageList(r.stdout).includes(pkg) : null;
  }

  /** The package of the current HOME activity (the default launcher), read on the device: never removed, whatever its
   *  name. null: no default (several launchers), or the device did not answer (Android before 7 has no such command):
   *  the names the station protects stay the guard then. */
  private async homePackage(): Promise<string | null> {
    const r = await this.sh(['cmd', 'package', 'resolve-activity', '--brief', '-a', 'android.intent.action.MAIN', '-c', 'android.intent.category.HOME']);
    return r.code === 0 && !r.timedOut ? parseResolvedActivity(r.stdout) : null;
  }

  /** 1.0.22: is the Samsung launcher (One UI Home) on the device? Never the default Home read early in the card: just
   *  after it became owner, the agent drops the choice of a launcher for an instant (KioskController.resetHomeChoice), a
   *  reading then answered « no default » and 1.0.21 asked the technician to pin the shortcut, gestures skipped. */
  private async samsungLauncherPresent(): Promise<boolean> {
    const r = await this.d.runner.shell(this.serial, ['pm', 'list', 'packages', '--user', '0', SAMSUNG_LAUNCHER], { timeoutMs: 30_000 });
    return r.code === 0 && !r.timedOut && r.stdout.split(/\r?\n/).some((l) => l.trim() === `package:${SAMSUNG_LAUNCHER}`);
  }

  /** The Samsung launcher is the default Home NOW, read again a few times 3 s apart (see samsungLauncherPresent). */
  private async samsungHomeNow(): Promise<boolean> {
    for (let i = 0; i < 4; i++) {
      if (i > 0) await this.sleep(3_000);
      if ((await this.homePackage()) === SAMSUNG_LAUNCHER) return true;
    }
    return false;
  }

  /**
   * 1.0.22, owner request of 20/12/2026: the Home screen arranged and the notifications cleared only once every required
   * app of the device is on it (the agent become owner installs some itself, after the list of the bench, and posts its
   * notifications as it goes): at most 5 minutes, polled every 5 s, then 15 s for the last notifications. The apps the
   * bench failed to install are not waited for. Written in the raw log.
   */
  private async waitSettled(): Promise<void> {
    let last = '';
    let same = 0;
    let polls = 0;
    let first: Set<string> | null = null;
    while (same < SETTLE_SAME && polls < SETTLE_MAX_POLLS) {
      if (polls > 0) await this.sleep(10_000);
      polls++;
      const r = await this.d.runner.shell(this.serial, ['pm', 'list', 'packages', '--user', '0'], { timeoutMs: 30_000 });
      if (r.code !== 0 || r.timedOut) continue;
      const pkgs = r.stdout.split(/\r?\n/).map((l) => l.trim().replace(/^package:/, '')).filter(Boolean).sort();
      first ??= new Set(pkgs);
      const sig = pkgs.join(',');
      same = sig === last ? same + 1 : 1;
      last = sig;
    }
    const arrived = last ? last.split(',').filter((x) => first !== null && !first.has(x)) : [];
    this.raw.push(redact(same >= SETTLE_SAME
      ? `[home] apps settled (${polls} reading(s), ${arrived.length} arrived meanwhile${arrived.length ? `: ${arrived.slice(0, 12).join(', ')}` : ''})`
      : `[home] apps still arriving after ${polls} readings (${arrived.length} arrived)`).slice(0, 400));
  }

  private async waitRequiredApps(): Promise<void> {
    const wanted = [...new Set(this.appLabels.map((l) => l.packageName))].filter((p) => PACKAGE_RE.test(p) && !this.appsFailedPkgs.has(p));
    let missing = wanted;
    let polls = 0;
    while (missing.length > 0 && polls < 60) {
      if (polls > 0) await this.sleep(5_000);
      polls++;
      const r = await this.d.runner.shell(this.serial, ['pm', 'list', 'packages', '--user', '0'], { timeoutMs: 30_000 });
      if (r.code !== 0 || r.timedOut) continue;
      const have = new Set(r.stdout.split(/\r?\n/).map((l) => l.trim().replace(/^package:/, '')));
      missing = wanted.filter((p) => !have.has(p));
    }
    this.raw.push(redact(missing.length ? `[home] required apps still missing after the wait: ${missing.join(', ')}` : `[home] required apps all on the device (${wanted.length}, ${polls} reading(s))`).slice(0, 400));
    await this.sleep(15_000);
  }

  /**
   * 1.0.15, « apps à retirer »: the packages the server names (removedApps), removed by ADB before the installs. Each
   * one, in the order of the list: never the agent nor a package the station never removes (isNeverRemovedPackage),
   * never an app the same answer installs (required wins, already decided by the server); absent for user 0: nothing to
   * do, nothing journaled; a listing the device did not answer: nothing concluded, the earlier result of this run
   * stands (a refusal stays a reservation); never the device owner nor an active administrator, never the current HOME
   * activity (both read once, on the first package found); else removeApp. A refusal goes on to the next one.
   * The journal: ONE entry per result code, not per package (the server keeps 64 entries per provisioning: a long list
   * would push the first steps out), {step: apps, status: ok | failed | skipped, code: app_remove*, detail: {packages}}
   * with the packages whose result changed in this pass (16 names per entry, the bound of the route; a resumed step
   * does not repeat them), written when the pass ends, an interrupted one included.
   */
  private async removeApps(view: AppsView, listed: string[] | null, installs: BenchRequiredAppView[], late = false): Promise<void> {
    const pkgs = [...new Set((Array.isArray(listed) ? listed : []).filter((p) => typeof p === 'string' && p.length <= 128 && PACKAGE_RE.test(p)))]
      .slice(0, REMOVE_MAX);
    if (!pkgs.length) return;
    const required = new Set(installs.map((a) => a.packageName));
    const gone = (c: AppRemoveCode | undefined): boolean => c === 'app_removed' || c === 'app_removed_for_user';
    let policy: PolicyReading | null = null;
    let home: string | null | undefined;
    const changed = new Map<AppRemoveCode, string[]>();
    try {
      for (const pkg of pkgs) {
        const before = this.removeResults.get(pkg);
        // 1.0.26, the late pass: only the packages absent at the first one (arrived since); nothing counted twice.
        if (late && before !== undefined) continue;
        let code: AppRemoveCode | null;
        if (pkg === PKG || isNeverRemovedPackage(pkg)) code = 'app_remove_protected';
        else if (required.has(pkg)) code = 'app_remove_required';
        else {
          const there = await this.packageListed(pkg);
          // No answer: nothing is concluded, the earlier result stands (a refusal is not forgotten).
          if (there === null) code = before ?? null;
          else if (!there) code = gone(before) ? before as AppRemoveCode : null;
          else {
            policy ??= await this.readPolicy();
            if (home === undefined) home = await this.homePackage();
            if (policy.deviceOwner === pkg || policy.activeAdmins.some((c) => c.startsWith(`${pkg}/`))) code = 'app_remove_admin';
            else if (home === pkg) code = 'app_remove_protected';
            else {
              view.removing = pkg;
              this.d.onChange?.();
              await this.d.requireApproved();
              code = await this.removeApp(pkg);
              view.removing = null;
            }
          }
        }
        if (code === null) { this.removeResults.delete(pkg); continue; }
        if (code !== before) {
          this.removeResults.set(pkg, code);
          changed.set(code, [...(changed.get(code) ?? []), pkg]);
        }
        if (gone(code)) view.removed++;
        else if (code === 'app_remove_failed') view.removeFailed.push(pkg);
        else view.removeKept.push(pkg);
        this.d.onChange?.();
      }
    } finally {
      for (const [code, names] of changed) {
        for (let i = 0; i < names.length; i += REMOVE_ENTRY_PACKAGES) {
          this.journal({
            step: 'apps', status: gone(code) ? 'ok' : code === 'app_remove_failed' ? 'failed' : 'skipped', at: this.d.api.nowIso(), code,
            detail: { packages: names.slice(i, i + REMOVE_ENTRY_PACKAGES) },
          });
        }
      }
    }
    if (changed.size) await this.flush();
  }

  /** One package: `pm uninstall`, then `pm uninstall --user 0` when Android refused (a system app) or the package is
   *  still there (a system app whose update only was removed). Gone only when the listing no longer shows it. */
  private async removeApp(pkg: string): Promise<AppRemoveCode> {
    const plain = await this.sh(['pm', 'uninstall', pkg]);
    if (parsePmUninstall(`${plain.stdout}\n${plain.stderr}`) && (await this.packageListed(pkg)) === false) return 'app_removed';
    const user = await this.sh(['pm', 'uninstall', '--user', '0', pkg]);
    return parsePmUninstall(`${user.stdout}\n${user.stderr}`) && (await this.packageListed(pkg)) === false ? 'app_removed_for_user' : 'app_remove_failed';
  }

  /**
   * 30/11/2026: the runtime permissions of the policies of the device (agent:grant[<package>/<permission>]), applied by
   * ADB whatever the role: `pm grant` / `pm revoke` (granted / denied). A device the agent only administers gets them
   * only here (its policy never carries them); an owner keeps them by its agent. Best effort: a refusal (an app absent,
   * a permission it does not declare, not a runtime one) is noted in the raw journal and never fails the run. A server
   * older than this answers 404: nothing to do. Never the agent itself.
   */
  private async applyGrants(): Promise<void> {
    const id = this.plan?.provisioningId;
    const fetch = this.d.api.permissionGrants;
    if (!id || !fetch) return;
    let list: BenchPermissionGrantView[];
    try {
      list = await fetch.call(this.d.api, id);
    } catch (err) {
      if (err instanceof BenchApiError && (err.status === 404 || ['not_enrolled', 'device_outside_target', 'target_refused'].includes(err.code))) return;
      this.raw.push(redact(`[grants] list unavailable: ${err instanceof Error ? err.message : String(err)}`));
      return;
    }
    const PERM = /^[A-Za-z][A-Za-z0-9_]*(.[A-Za-z0-9_]+)+$/;
    const PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(.[A-Za-z][A-Za-z0-9_]*)+$/;
    let applied = 0;
    let refused = 0;
    for (const g of Array.isArray(list) ? list.slice(0, 64) : []) {
      if (!g || typeof g.packageName !== 'string' || !PKG_RE.test(g.packageName) || g.packageName === PKG) continue;
      if (typeof g.permission !== 'string' || g.permission.length > 200 || !PERM.test(g.permission)) continue;
      if (g.state !== 'granted' && g.state !== 'denied') continue;
      const r = await this.sh(['pm', g.state === 'granted' ? 'grant' : 'revoke', g.packageName, g.permission]);
      const out = `${r.stdout}
${r.stderr}`.trim();
      if (r.code === 0 && !/Exception|Error|Unknown/i.test(out)) applied++;
      else { refused++; this.raw.push(redact(`[grants] ${g.state} ${g.packageName} ${g.permission}: ${out.slice(0, 200) || `exit ${r.code}`}`)); }
    }
    if (applied || refused) this.raw.push(redact(`[grants] applied ${applied}, refused ${refused}`));
  }

  /** One app: its file (cache, SHA-256, signer), `adb install -r` (never -t nor -d), the code of its answer. */
  private async installApp(provisioningId: string, app: BenchRequiredAppView): Promise<BenchAppResultCode> {
    // 1.0.18 (20/12/2026): an agent become owner installs the apps of its policy itself, at the same time as the bench;
    // the server then no longer serves a file it sees installed (404), or the bench cannot install a format the agent
    // can. The app already on the device at the version asked or newer counts as installed, before and after a failure.
    if (await this.presentOnDevice(app)) return 'app_installed';
    const code = await this.installAppFile(provisioningId, app);
    if (code !== 'app_installed' && await this.presentOnDevice(app)) {
      this.raw.push(redact(`[apps] ${app.packageName}: ${code}, but the device now holds it (installed by the agent)`));
      return 'app_installed';
    }
    return code;
  }

  private async presentOnDevice(app: BenchRequiredAppView): Promise<boolean> {
    // Android 9+: `pm list packages --show-versioncode` (no line: absent); before, `dumpsys package`.
    const pkg = app.packageName;
    const v = (this.identity?.sdkInt ?? 0) >= 28
      ? parsePmVersion((await this.sh(['pm', 'list', 'packages', '--show-versioncode', pkg])).stdout, pkg)
      : parseDumpsysVersion((await this.sh(['dumpsys', 'package', pkg])).stdout);
    return v !== null && v >= app.versionCode;
  }

  private async installAppFile(provisioningId: string, app: BenchRequiredAppView): Promise<BenchAppResultCode> {
    const check = await ensureAppApk(this.d.apkCacheDir, app, (dest) => this.downloadPackage(app.sha256, provisioningId, dest));
    if (!check.ok) {
      this.raw.push(redact(`[apps] ${app.packageName} ${app.versionCode}: ${check.code} (${check.reason})`));
      return check.code;
    }
    await this.quietVerifier();
    if (check.signer === 'unread') {
      this.raw.push(redact(`[apps] ${app.packageName}: its signer could not be read on this PC; the SHA-256 of the file served by Obligarth is relied on`));
    } else if (check.signer === 'unknown') {
      this.raw.push(redact(`[apps] ${app.packageName}: no signer known to the store; the SHA-256 of the file served by Obligarth is relied on`));
    }
    // 1.0.17: an archive of split APKs (base + config splits) goes through `adb install-multiple`, the ABI split
    // chosen from what the device runs.
    const splits = await splitFilesOf(check.file, await this.deviceAbis(), app.signerSha256);
    if (splits.kind === 'refused') {
      this.raw.push(redact(`[apps] ${app.packageName} ${app.versionCode}: ${splits.code} (${splits.reason})`));
      return splits.code;
    }
    let r: AdbResult;
    if (splits.kind === 'splits') {
      this.raw.push(redact(`[apps] ${app.packageName}: split archive, ${splits.files.length} part(s), signer ${splits.signer}`));
      r = await this.d.runner.installMultiple(this.serial, splits.files, ['-r']);
      this.note(['install-multiple', '-r', `<${app.packageName}: ${splits.files.length} parts>`], r);
      rmSync(dirname(splits.files[0]), { recursive: true, force: true });
    } else {
      r = await this.d.runner.install(this.serial, check.file, ['-r']);
      this.note(['install', '-r', `<${app.packageName}.apk>`], r);
    }
    if (r.timedOut) return 'app_install_failed';
    return benchAppInstallCode(`${r.stdout}\n${r.stderr}`);
  }

  private abis: string[] | null = null;
  /** The ABIs the device runs, preferred first (`ro.product.cpu.abilist`); read once per card. */
  private async deviceAbis(): Promise<string[]> {
    if (this.abis) return this.abis;
    const r = await this.sh(['getprop', 'ro.product.cpu.abilist']);
    const list = r.stdout.trim().split(',').map((a) => a.trim()).filter((a) => /^[a-z0-9_-]{2,20}$/.test(a));
    if (list.length > 0) this.abis = list;
    return list;
  }

  /** The download of an app, tried again on 429 (the per-station limits of the server: 2 at once, 300 an hour). */
  private async downloadPackage(sha256: string, provisioningId: string, dest: string): Promise<void> {
    for (let attempt = 0; ; attempt++) {
      try {
        await this.d.api.downloadPackage(sha256, provisioningId, dest);
        return;
      } catch (err) {
        if (err instanceof BenchApiError && err.status === 429 && attempt < PACKAGE_RETRIES) {
          rmSync(dest, { force: true });
          const after = Number(err.details?.retryAfter);
          await this.sleep(Math.min(60, Number.isFinite(after) && after > 0 ? after : 10) * 1_000);
          continue;
        }
        throw err;
      }
    }
  }

  // ── wait_enroll, verify, finalize ──────────────────────────────────────

  private async waitEnroll(): Promise<void> {
    const id = this.plan!.provisioningId;
    this.mark('wait_enroll', 'running');
    this.tone = 'wait';
    const deadline = this.now() + this.t.enrollMs;
    let n = 0;
    let enrolledOnDevice = 0;
    const modern = (this.agent?.versionCode ?? 0) >= BENCH_OWNER_MIN_VERSION_CODE;
    while (this.now() < deadline) {
      const st = await this.d.api.provisioning(id);
      this.serverState = st;
      if (st.state === 'enrolled' || st.state === 'completed') { this.mark('wait_enroll', 'ok'); this.tone = 'act'; return; }
      if (st.state === 'failed') {
        const c = st.errorCode === 'identity_mismatch' ? 'identity_mismatch' : (st.errorCode ?? 'enroll_timeout');
        this.mark('wait_enroll', 'failed', c);
        throw new Fail(c);
      }
      if (st.state === 'abandoned' || st.state === 'expired') { this.mark('wait_enroll', 'failed', 'enroll_timeout'); throw new Fail('enroll_timeout'); }
      if (modern && ++n % this.t.stateEvery === 0) {
        const a = await this.benchCall('state');
        if (a?.phase === 'TOKEN_REJECTED') {
          this.mark('wait_enroll', 'failed', 'token_rejected');
          throw new Hold({ code: 'token_rejected', choices: ['reissue'], attention: true });
        }
        if (a?.phase === 'ENROLLED') {
          if (++enrolledOnDevice >= 3) { this.mark('wait_enroll', 'failed', 'agent_already_enrolled'); throw new Fail('agent_already_enrolled'); }
        } else {
          enrolledOnDevice = 0;
        }
        if (a?.last && ['network_error', 'clock', 'link_lost'].includes(a.last)) this.hint = a.last;
      }
      await this.sleep(this.t.pollMs);
    }
    this.mark('wait_enroll', 'failed', 'enroll_timeout');
    throw new Hold({ code: 'enroll_timeout', choices: ['reissue'], attention: true });
  }

  private async verify(): Promise<void> {
    this.mark('verify', 'running');
    const id = this.plan!.provisioningId;
    const owner = this.roleChosen === 'device_owner';
    const modern = (this.agent?.versionCode ?? 0) >= BENCH_OWNER_MIN_VERSION_CODE;
    const policy = await this.readPolicy();
    if (owner && policy.deviceOwner !== PKG) { this.mark('verify', 'failed', 'owner_failed'); throw new Fail('owner_failed'); }
    if (!owner && !policy.agentAdminActive) { this.mark('verify', 'failed', 'admin_lost'); throw new Fail('admin_lost'); }
    const deadline = this.now() + this.t.verifyMs;
    let n = 0;
    for (;;) {
      const st = await this.d.api.provisioning(id);
      this.serverState = st;
      const reported = !!st.agent && (!owner || !modern || st.agent.deviceOwner === true);
      if (reported) break;
      if (this.now() >= deadline) { this.mark('verify', 'failed', 'owner_failed'); throw new Fail('owner_failed', { detail: 'not_reported' }); }
      if (modern && ++n % 5 === 0) await this.benchCall('poll');
      await this.sleep(this.t.pollMs);
    }
    const st = this.serverState!;
    if (st.identityState === 'mismatch') { this.mark('verify', 'failed', 'identity_mismatch'); throw new Fail('identity_mismatch'); }
    const warn = owner && !modern ? 'owner_unconfirmed' : st.identityState === 'unconfirmed' ? 'identity_unconfirmed' : null;
    this.mark('verify', warn ? 'warn' : 'ok', warn ?? (owner ? 'owner_confirmed' : 'admin_confirmed'));
  }

  private async finalize(): Promise<void> {
    const id = this.plan!.provisioningId;
    await this.d.requireApproved();
    this.mark('finalize', 'running');
    await this.flush();
    const deadline = this.now() + this.t.verifyMs;
    for (;;) {
      try {
        await this.d.api.result(id, { outcome: 'completed', roleDeclared: this.roleChosen! });
        break;
      } catch (err) {
        if (err instanceof BenchApiError && err.code === 'not_verified' && this.now() < deadline) {
          await this.benchCall('poll');
          await this.sleep(this.t.pollMs);
          continue;
        }
        if (err instanceof BenchApiError && err.code === 'not_verified') { this.mark('finalize', 'failed', 'owner_failed'); throw new Fail('owner_failed'); }
        throw err;
      }
    }
    this.serverState = { ...(this.serverState as ProvisioningState), state: 'completed' };
    const cut = this.target?.disableDevOptions === true;
    this.mark('finalize', 'ok', cut ? 'adb_cut' : 'adb_kept');
    await this.flush();
    this.outcome = 'completed';
    // « Terminé avec réserves » (lot BANC-A): an app was not installed; the device is enrolled all the same.
    this.tone = this.apps && (this.apps.failed.length > 0 || this.apps.removeFailed.length > 0) ? 'warn' : 'ok';
    await this.screenRestore();
    if (cut) {
      // ONE script: the second of two calls would die with ADB. The device then leaves adb: expected. The cut is
      // acquired only when the agent reports adbEnabled=false.
      this.adbCut = 'pending_agent';
      try {
        await this.script(['settings put global development_settings_enabled 0', 'settings put global adb_enabled 0'], 'finalize');
      } catch (err) {
        if (!(err instanceof DeviceGoneError)) throw err;
      }
    }
    this.d.onFinished?.(this);
  }
}
