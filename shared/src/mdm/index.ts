// MDM data model: vocabulary, rules and views shared with the console (docs: modele-donnees-mdm §10.1).
export * from './enums';
export * from './ownership';
export * from './states';
export * from './devices';
// Policies (lot B5b, modele §7): content, envelope and versions, effective state, impact, Apple catalog and keys.
export * from './policyContent';
export * from './policy';
export * from './effective';
export * from './impact';
export * from './apple/catalog';
export * from './apple/availability';
export * from './apple/keys';
export * from './apple/form';
export * from './apple/formValues';
// Command queue (lot B4, integration-apple-edge §8): states, views, outcomes.
export * from './commands';
// DDM engine (lot B5a, integration-apple-edge §9.9): declaration set, statuses and status items of a device.
export * from './ddm';
// Enrollment (lot C1, integration-apple-edge §10.1, §10.9): profiles, links, invitations, sessions.
export * from './enrollment';
export * from './operations';
// Apple integrations (lot C3, integration-apple-edge §11): push certificate, ADE servers, deadlines, readiness.
export * from './integrations';
// Catalog of apps and Apps and Books (lot C4, modele §8, integration-apple-edge §11.3).
export * from './apps';
// AppConfig specification of an app and the check of a managed configuration (P0-7 §5).
export * from './appConfig';
// Android bridge agent (agent-pont-android §4, §7): contract vocabulary and views of the console.
export * from './legacyAgent';
// Bench station (lot BANC): enrollment by ADB, the agent as the owner of the device.
export * from './bench';
// Policies of the bridge agent (lot PONT-POL): the section, its keys and rules, the report; the importers.
export * from './legacyAgentPolicy';
export * from './deviceValuesImport';
export * from './mobicontrolImport';
// Rule language of the inventory (P0-5 §2): dynamic groups, assignment filters, saved views.
export * from './rules';
// Saved views of the device list (P0-5 §4.1, §5).
export * from './deviceViews';
// Dynamic groups (P0-5 §4.2, §5).
export * from './smartGroups';
// Remote assistance (P0-15 §6): sessions, limits, messages of the stream.
export * from './remote';
// Sites (lot P1-SITE): where a device is, the values its file templates read, the import.
export * from './sites';
// OS update campaigns (P0-8 §5): catalog of releases, campaigns in rings, adoption.
export * from './osUpdates';
// Dynamic certificates (P0-3 §5): CA connectors, credential templates and issuances.
export * from './pki';
