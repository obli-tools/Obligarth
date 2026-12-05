import { registerAssetPayloadExpander, registerDeclarationProvider } from '../apple/ddm';
import { onUnenrollCleanup } from '../apple/devices/jobs';
import { registerApplePki } from '../apple/pki';
import { pkiAlertDefinitions } from '../mdm/pki/alerts';
import { expandAssetPayload, pkiDeclarationProvider } from '../mdm/pki/assetDelivery';
import { registerPkiAuditActions } from '../mdm/pki/audit';
import { registerCredentialDeliverers } from '../mdm/pki/deliverers';
import { registerPkiGuards } from '../mdm/pki/guards';
import { registerPkiIssuance } from '../mdm/pki/issuance';
import { registerPkiRevocation, revokeDeviceCredentials } from '../mdm/pki/revocation';
import { registerRevokeCredentialsAction } from '../mdm/pki/revokeAction';
import { registerAlertDefinitions } from '../services/alertCatalog';
import { registerSecretColumn } from '../vault';

// =============================================================================
// DYNAMIC CERTIFICATES (lot P0-3): their hooks into the core's registries, registered here and only here; index.ts
// calls registerPkiModule() right after registerAppleModule(), before anything starts. No I/O.
//   - the sealed columns: the secret of a connector (NDES password, static challenge, EST RA identity; lost: emptied,
//     the connector goes to error) and the transient challenge of an issuance (lost: emptied, prepared again);
//   - the audit actions (mdm/pki/audit.ts) and the deliverers (mdm/pki/deliverers.ts: apple; android reserved);
//   - T3: the alerts pki.* (mdm/pki/alerts.ts), the approval type 'pki' and the restrictable action mdm.pki_ca
//     (mdm/pki/guards.ts), the internal CA over apple-edge and the outbox handler pki.certificate_issued
//     (apple/pki/index.ts). The routes are mounted at /api/mdm/pki by routes/index.ts.
//   - T5: the issuance cycle (mdm/pki/issuance.ts): the job pki.issuance-prepare, the credential gate of the Apple
//     provider, the hooks of the reconciliation and of the CertificateList ingestion.
//   - T6: the renewal and the revocation (mdm/pki/revocation.ts): the jobs pki.renewals-scan, pki.renewals-tenant and
//     pki.revoke, the hook of a profile removed, the cleanup of a departure; the guarded action mdm.revoke_credentials
//     (mdm/pki/revokeAction.ts).
//   - T9: the declaration provider pki (the DDM credential assets, mdm/pki/assetDelivery.ts) and the expander of the
//     relay that puts the token in their DataURL when apple-edge fetches them; their data is served by
//     the device surface (GET /t/<key>/asset/<token>, apple/enrollment/surface.ts).
// =============================================================================

let registered = false;

export function registerPkiModule(): void {
  if (registered) return;
  registered = true;
  registerSecretColumn({
    table: 'pki_connectors', column: 'secret_enc', pk: 'id', pkType: 'uuid',
    tenantColumn: 'tenant_id', encoding: 'utf8', owner: 'mdm.pki', onLoss: 'null',
  });
  registerSecretColumn({
    table: 'credential_issuances', column: 'challenge_enc', pk: 'id', pkType: 'uuid',
    tenantColumn: 'tenant_id', encoding: 'utf8', owner: 'mdm.pki', transient: true, onLoss: 'null',
  });
  registerPkiAuditActions();
  registerCredentialDeliverers();
  registerAlertDefinitions('pki', pkiAlertDefinitions());
  registerPkiGuards();
  registerApplePki();
  registerPkiIssuance();
  registerPkiRevocation();
  registerRevokeCredentialsAction();
  registerDeclarationProvider(pkiDeclarationProvider);
  registerAssetPayloadExpander(expandAssetPayload);
  onUnenrollCleanup(async (trx, tenantId, deviceId) => { await revokeDeviceCredentials(trx, tenantId, deviceId); });
}
