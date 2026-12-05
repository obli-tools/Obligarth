// Audit actions of the dynamic certificates (P0-3 §4.3): identifiers, codes and counters only in the details, never a
// challenge, a token, a password nor the PEM of a key.
import { registerAuditActions } from '../../audit';

let registered = false;

export function registerPkiAuditActions(): void {
  if (registered) return;
  registered = true;
  registerAuditActions([
    { name: 'pki.connector_created', criticality: 'critical', label: 'Certificates: CA connector created' },
    { name: 'pki.connector_updated', criticality: 'critical', label: 'Certificates: CA connector changed' },
    { name: 'pki.connector_retired', criticality: 'critical', label: 'Certificates: CA connector retired' },
    { name: 'pki.ca_rotated', criticality: 'critical', label: 'Certificates: internal CA rotated' },
    { name: 'pki.template_created', criticality: 'standard', label: 'Certificates: credential template created' },
    { name: 'pki.template_updated', criticality: 'standard', label: 'Certificates: credential template changed' },
    { name: 'pki.template_retired', criticality: 'standard', label: 'Certificates: credential template retired' },
    { name: 'pki.certificate_issued', criticality: 'standard', label: 'Certificates: device certificate issued' },
    { name: 'pki.certificate_renewed', criticality: 'standard', label: 'Certificates: device certificate renewed' },
    { name: 'pki.certificate_revoked', criticality: 'standard', label: 'Certificates: device certificate revoked' },
    { name: 'pki.revocation_manual_required', criticality: 'standard', label: 'Certificates: revocation by hand required at the outside CA' },
  ]);
}
