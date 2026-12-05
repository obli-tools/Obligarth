import { Router } from 'express';
import { requireAuth } from '../middleware/auth';
import { requireTenant } from '../middleware/tenant';
import { delegatedAuth } from '../middleware/delegatedAuth';

// Route imports
import authRoutes from './auth.routes';
import twoFactorRoutes from './twoFactor.routes';
import deviceKeyRoutes from './deviceKey.routes';
import obligateCallbackRoutes from './obligateCallback.routes';
import profileRoutes from './profile.routes';
import tenantRoutes from './tenant.routes';
import usersRoutes from './users.routes';
import teamsRoutes from './teams.routes';
import groupsRoutes from './groups.routes';
import settingsRoutes from './settings.routes';
import notificationsRoutes from './notifications.routes';
import maintenanceRoutes from './maintenance.routes';
import { liveAlertRouter as liveAlertsRoutes } from './liveAlert.routes';
import adminRoutes from './appConfig.routes';
import smtpRoutes from './smtpServer.routes';

// Devices and the other tenant-scoped modules
import deviceRoutes from './device.routes';
import softwareRepoRoutes from './softwareRepo.routes';
import repoPublicRoutes from './repoPublic.routes';
import reportRoutes from './report.routes';
import systemRoutes from './system.routes';
import permissionSetsRoutes from './permissionSets.routes';
import approvalRoutes from './approval.routes';
import auditRoutes from './audit.routes';
import restrictionRoutes from './restriction.routes';
import mobileAppRoutes from './mobileApp.routes';
import { createLegacyAgentPublicRouter } from '../legacyAgent/publicDownload';
import { createAppleCommandsRouter } from '../apple/commands';
import { defaultRuntime } from '../jobs';
import { createJobsAdmin } from '../jobs/admin';
import { createJobsAdminRouter } from '../jobs/admin.routes';
import { createOutboxAdminRouter } from '../jobs/outbox/admin.routes';
import { createVaultAdminRouter } from '../vault/admin.routes';
import { createOpsAdminRouter } from '../ops/routes';
import { createPrivacyRouter } from '../privacy';
import { createAuditAdminRouter } from '../audit/admin.routes';
import { createGuardRouter } from '../guard/routes';
import { createAppleEdgeAdminRouter } from '../apple/admin.routes';
import { createAppleDdmRouter } from '../apple/ddm/routes';
import { createAppleOperationsRouter } from '../apple/reconcile/routes';
import { createEnrollmentRouter } from '../apple/enrollment';
import { createAppleAdminIntegrationsRouter, createAppleIntegrationsRouter } from '../apple/integrations';
import { createMdmRouter } from '../mdm';
import { createPkiRouter } from '../mdm/pki/routes';
import { createDeviceSiteRouter, createSitesRouter } from '../sites/routes';
import { createAndroidAdminRouter } from '../android/routes/admin.routes';
import { createAndroidAppsRouter } from '../android/routes/apps.routes';
import { createAndroidByodRouter } from '../android/routes/byod.routes';
import { createAndroidCommandsRouter } from '../android/routes/commands.routes';
import { createAndroidConsoleRouter } from '../android/routes/console.routes';
import { createAndroidEnrollmentRouter } from '../android/routes/enrollment.routes';
import { createAndroidEnrollmentFlowsRouter } from '../android/routes/enrollmentFlows.routes';
import { createAndroidTenantRouter } from '../android/routes/enterprise.routes';
import { createAndroidInboxAdminRouter } from '../android/routes/inbox.routes';
import { createAndroidKioskRouter } from '../android/routes/kiosk.routes';
import { createAndroidOperationsAdminRouter, createAndroidOperationsRouter } from '../android/routes/operations.routes';
import { createAndroidSignupCallbackRouter } from '../android/routes/signupCallback.routes';
import { createLegacyAgentRouter } from '../legacyAgent/routes';
import { createRemoteSessionsRouter } from '../remote/routes';
import { createLegacyAgentAdminRouter } from '../legacyAgent/admin.routes';
import { createAccessKeysRouter } from '../mcp/keys/routes';
import { createMcpAuthorizationsRouter } from '../mcp/authorizations/routes';
import { createMcpAdminRouter } from '../mcp/admin.routes';
import { createObliwatchConsoleRouter } from '../integrations/obliwatch/consent';
import { obliwatchIntegrationEnabled } from '../integrations/obliwatch/config';
import { createBenchStationRouter } from '../bench/api.routes';
import { createBenchAdminRouter } from '../bench/admin.routes';
import { createBenchHistoryRouter } from '../bench/history.routes';
import { createBenchOwnedRouter } from '../bench/owned.routes';

const router = Router();

// ── Public / auth ────────────────────────────────────────────────────────────
router.use('/auth', authRoutes);
router.use('/auth', obligateCallbackRoutes);  // sso-config, connected-apps, app-info (under /api/auth)
router.use('/mobile', mobileAppRoutes);    // Public: Android app version + APK download (/api/mobile/android/*)
router.use('/repo', repoPublicRoutes);   // script-facing software repo (per-tenant access key auth)
// The APK of the bridge agent, public: the last resort of a device to put right in the shop (legacyAgent/publicDownload.ts)
router.use('/legacy-agent/public', createLegacyAgentPublicRouter());
router.use('/system', systemRoutes);       // system info / about (admin only, no tenant required)
// Return of Google after the signup of an Android enterprise (android-amapi §6.2, AN48): public and mute, no session
// (the customer's administrator may have no account here), its own limiter, never logged (client/nginx.conf).
router.use('/android/signup', createAndroidSignupCallbackRouter());
// The surface of the bench stations (lot BANC §3.5): Authorization: Bench <token>, no session, its own guard, limiters
// and JSON 404 (never a fall-through to the console); the installer of the station is public.
router.use('/bench', createBenchStationRouter());

// ── Authenticated, no tenant required ───────────────────────────────────────
// Device-bound 2FA (the account's phones) — before /profile. A 404 here tells
// the Android app that this server has no device keys.
router.use('/profile/device-keys', requireAuth, deviceKeyRoutes);
router.use('/profile/2fa', twoFactorRoutes); // must be before /profile (auth handled inside twoFactorRoutes)
router.use('/profile', requireAuth, profileRoutes);
router.use('/tenants', requireAuth, tenantRoutes);
router.use('/tenant', requireAuth, tenantRoutes);
router.use('/live-alerts', requireAuth, liveAlertsRoutes);

// ── Authenticated + tenant scoped ────────────────────────────────────────────
const tenantRouter = Router();

// Cross-app delegated reads. A short-lived Obligate-signed token naming a USER
// stands in for the session on a small allowlist of device read routes, and
// resolves to the local Obligarth user, so requireAuth / requireTenant and every
// RBAC guard below run against that user unchanged. Registered before
// requireAuth because it is an alternative credential, not an extra check;
// requests without the header fall straight through to the session path.
// See middleware/delegatedAuth.ts.
tenantRouter.use('/devices', delegatedAuth);

tenantRouter.use(requireAuth, requireTenant);

// The device registry of the MDM (modele-donnees-mdm §10.6): devices, inventory, end users, fleet;
// /devices keeps the two timeline routes of the change events (Oblidesk's contract).
// The site of one device (lot P1-SITE), before the registry's router.
tenantRouter.use('/mdm',         createDeviceSiteRouter());
// The certificate authorities and the certificate templates (P0-3 §4.3): read with settings or mdm.certificates.manage.
tenantRouter.use('/mdm/pki',     createPkiRouter());
tenantRouter.use('/mdm',         createMdmRouter());
// The sites of the tenant (lot P1-SITE §2.3): list, record, import, the sites from the custom fields.
tenantRouter.use('/sites',       createSitesRouter());
tenantRouter.use('/devices',     deviceRoutes);
tenantRouter.use('/software-repo', softwareRepoRoutes);
tenantRouter.use('/reports',     reportRoutes);
tenantRouter.use('/groups',      groupsRoutes);
tenantRouter.use('/settings',    settingsRoutes);
tenantRouter.use('/notifications', notificationsRoutes);
tenantRouter.use('/users',       usersRoutes);
tenantRouter.use('/teams',       teamsRoutes);
tenantRouter.use('/maintenance', maintenanceRoutes);
tenantRouter.use('/approvals',   approvalRoutes);
tenantRouter.use('/audit-log',   auditRoutes);
tenantRouter.use('/restrictions', restrictionRoutes);
// Guards against mass erasure (audit-durci §10.11): guarded actions, freeze,
// settings, designated approvers.
tenantRouter.use('/guard',       createGuardRouter());
// Enrollment profiles, links, invitations and sessions (integration-apple-edge §10.9; apple/enrollment/routes.ts),
// before the other /apple routers.
tenantRouter.use('/apple/enrollment', createEnrollmentRouter());
// The Apple integrations of the console: push certificate, ADE servers, deadlines, readiness (integration-apple-edge
// §11.6, lot C3; apple/integrations/routes.ts): its own paths only, each with its capability.
tenantRouter.use('/apple', createAppleIntegrationsRouter());
// The MDM command queue of the console (integration-apple-edge §8.12): actions and queue of a device, commands,
// cancellation, relaunch, timeline (apple/commands/routes.ts).
tenantRouter.use('/apple',       createAppleCommandsRouter());
// Operations (integration-apple-edge §13, lot C5): enrollments unknown to the brain (attach, release), the
// verified retirement of a device, the revocation of a stolen device's identity (apple/reconcile/routes.ts).
tenantRouter.use('/apple', createAppleOperationsRouter());
// Android (android-amapi §3.3, lot AN-A2): the enterprise of the tenant and its operation (mdm.integrations.manage),
// enrollment tokens, approvals, BYOD invitations, sign-in URL, zero-touch and KME (mdm.enrollment.manage and
// mdm.integrations.manage), apps of the catalog and iframes (mdm.apps.manage), commands and kiosks of a device
// (devices.manage); each router names its own capability. A tenant without a linked enterprise, or an instance with
// ANDROID_MODE off, is answered by the routes themselves (404, 409 or 503 androidDisabled).
tenantRouter.use('/android', createAndroidTenantRouter());
tenantRouter.use('/android', createAndroidOperationsRouter());
tenantRouter.use('/android', createAndroidEnrollmentRouter());
tenantRouter.use('/android', createAndroidEnrollmentFlowsRouter());
tenantRouter.use('/android', createAndroidByodRouter());
tenantRouter.use('/android', createAndroidAppsRouter());
tenantRouter.use('/android', createAndroidCommandsRouter());
tenantRouter.use('/android', createAndroidKioskRouter());
// The reads of the Android console (lot AN-C2): onboarding, policy catalog, tokens, approvals, device facet and menu.
tenantRouter.use('/android', createAndroidConsoleRouter());
// The platform side of Android (master tenant, platform administrators): identity, health, quota, orphan
// enterprises, deadline of the service account key.
tenantRouter.use('/admin/android', createAndroidAdminRouter());
tenantRouter.use('/admin/android', createAndroidOperationsAdminRouter());
// The dead letters of the Android inbox (lot AN-C2, section 7.2): list, audited detail, redrive, discard.
tenantRouter.use('/admin/android/inbox', createAndroidInboxAdminRouter());
// Background jobs administration (master tenant, platform administrators;
// jobs/admin.routes.ts), before /admin/config.
tenantRouter.use('/admin/jobs', createJobsAdminRouter(createJobsAdmin(defaultRuntime)));
// The apple-edge outbox consumer: state, dead letters (master tenant,
// platform administrators; jobs/outbox/admin.routes.ts).
tenantRouter.use('/admin/outbox', createOutboxAdminRouter());
// apple-edge: its state and the tenant registry (master tenant, platform
// administrators; apple/admin.routes.ts).
tenantRouter.use('/admin/apple-edge', createAppleEdgeAdminRouter());
// The deadlines of every tenant and of the instance (master tenant, platform administrators; lot C3).
tenantRouter.use('/admin/apple', createAppleAdminIntegrationsRouter());
// The DDM engine seen from the console: declaration set, status items, forced synchronisation of a device
// (apple/ddm/routes.ts).
tenantRouter.use('/apple', createAppleDdmRouter());
// The vault of secrets: state, escrow events, key rotations (master tenant,
// platform administrators; vault/admin.routes.ts).
tenantRouter.use('/admin/vault', createVaultAdminRouter());
// The observability of the instance: readiness in detail, metrics listener, backlog of the commands (master tenant,
// platform administrators; ops/routes.ts, P0-13 T8).
tenantRouter.use('/admin/ops', createOpsAdminRouter());
// The privacy profiles of the tenant (P0-13 T3, CNF-02): read with settings, audit.read or mdm.privacy.manage; a change
// is always an approval request (privacy/routes.ts).
tenantRouter.use('/privacy', createPrivacyRouter());
// The Android bridge agent (agent-pont-android §7): the console of the tenant, the platform's (versions of the agent,
// instance key, settings; master tenant, platform administrators).
tenantRouter.use('/legacy-agent', createLegacyAgentRouter());
// The remote assistance sessions (P0-15 §4.2): request, journal, end, escalation, settings (remote/routes.ts).
tenantRouter.use('/remote-sessions', createRemoteSessionsRouter());
tenantRouter.use('/admin/legacy-agent', createLegacyAgentAdminRouter());
// The bench stations (lot BANC §3.2): the platform's (master tenant, platform administrators: approval, targets, version
// served), the history of the provisionings and the stations that target the tenant (mdm.bench.manage). No bench session
// since 28/11/2026 (/bench-sessions removed): an approved station acts within its targets by itself.
tenantRouter.use('/admin/bench-stations', createBenchAdminRouter());
tenantRouter.use('/bench-provisionings', createBenchHistoryRouter());
// Lot BANC-T: the stations a client tenant owns (claim by the code of the station, management, targets of its tenant).
tenantRouter.use('/bench-stations', createBenchOwnedRouter());
// The MCP server in the console: the user's personal access keys and the tenant managers' oversight of them, the
// authorizations an AI agent asked (approved with a second factor), and the platform side (settings, tenant IP
// policies, blocks, every key; master tenant, platform administrators). /mcp itself is mounted by app.ts.
tenantRouter.use('/access-keys', createAccessKeysRouter());
tenantRouter.use('/mcp-authorizations', createMcpAuthorizationsRouter());
tenantRouter.use('/admin/mcp', createMcpAdminRouter());
// The consent of the tenant to the Obliwatch integration (GET/PUT /integrations/obliwatch/consent; capability
// 'settings', restriction obliwatch.settings_change), only while the integration is on. The read API itself
// (/api/integrations/obliwatch/v1) is mounted by app.ts, before the session.
// Off (the console's setting, read per request): the path falls through to the 404.
const obliwatchConsoleRouter = createObliwatchConsoleRouter();
tenantRouter.use('/integrations/obliwatch', (req, res, next) => (obliwatchIntegrationEnabled() ? obliwatchConsoleRouter(req, res, next) : next()));
// The hardened audit journal: retention, legal holds, SIEM destinations,
// seal keys (master tenant, platform administrators; audit/admin.routes.ts).
tenantRouter.use('/admin/audit', createAuditAdminRouter());
// A module's named platform settings are mounted before the core settings
// router (its PUT /:key would take their paths).
tenantRouter.use('/admin/config', adminRoutes);
tenantRouter.use('/admin/smtp-servers', smtpRoutes);
tenantRouter.use('/permission-sets', permissionSetsRoutes);
// Software licenses are dormant (design §6.1): license.routes.ts stays in the
// tree but is not mounted. No capability guards it (any member, viewer
// included, read and changed license keys); give it one before mounting it
// again.

router.use('/', tenantRouter);

export { router as routes };
