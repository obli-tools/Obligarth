// =============================================================================
// Alerts of the dynamic certificates (P0-3 §4.3), declared in the catalogue of the alerts opened to the modules
// (services/alertCatalog.ts, registerAlertDefinitions) by registerPkiModule, and raised by the catalogue service of the
// integration (apple/alerts/service.ts: stable key 'apple:<kind>:<connector id>', i18n key apple.alerts.<kind>, as the
// dynamic groups'). Same rules (I11): the parameters are identifiers, counts and configuration labels (the connector's
// label), never a device, a challenge nor an address. No import at run time: the unit tests load it.
//   pki.connector_unreachable        (high: warning, the scale of android/alerts.ts) an outside CA (NDES) or the internal CA of apple-edge did not answer a
//                                    test or a preparation; resolved by the next success or the retirement.
//   pki.issuance_failures            (medium: info) more than 10 issuances of a connector failed within the hour (evaluated
//                                    by the issuance jobs, T5).
//   pki.external_revocation_pending  (medium: info) certificates of an outside CA wait to be revoked by hand (P03-D7).
// The expiry of the CA of a connector is an item of the échéancier (kind pki_ca, alert deadline.pki_ca, 60 to 0 days).
// =============================================================================

export const PKI_ALERTS = {
  'pki.connector_unreachable': { scope: 'tenant', severity: 'warning', title: 'Certificate authority unreachable', message: 'The certificate authority {label} did not answer ({code}): device certificates cannot be prepared from it.' },
  'pki.issuance_failures': { scope: 'tenant', severity: 'info', title: 'Device certificates failing', message: '{count} device certificate(s) of {label} failed within the hour.' },
  'pki.external_revocation_pending': { scope: 'tenant', severity: 'info', title: 'Certificates to revoke at the outside CA', message: '{count} certificate(s) of {label} must be revoked by hand at the certificate authority: export the list.' },
} as const;

export type PkiAlertKind = keyof typeof PKI_ALERTS;

export const PKI_ALERTS_FR: Record<PkiAlertKind, { title: string; message: string }> = {
  'pki.connector_unreachable': { title: 'Autorité de certification injoignable', message: "L'autorité de certification {label} n'a pas répondu ({code}) : les certificats des appareils ne peuvent pas être préparés à partir d'elle." },
  'pki.issuance_failures': { title: 'Échecs de certificats des appareils', message: "{count} certificat(s) d'appareil de {label} ont échoué dans l'heure." },
  'pki.external_revocation_pending': { title: "Certificats à révoquer auprès de l'AC externe", message: "{count} certificat(s) de {label} doivent être révoqués à la main auprès de l'autorité de certification : exportez la liste." },
};

/** Failures of one connector within an hour beyond which pki.issuance_failures is raised. */
export const PKI_ISSUANCE_FAILURES_PER_HOUR = 10;

/** The definitions of the alerts of the dynamic certificates for registerAlertDefinitions. */
export function pkiAlertDefinitions(): Array<{
  key: string; scope: 'tenant'; severity: 'info' | 'warning' | 'critical'; title: string; message: string;
  fr: { title: string; message: string }; i18nKey: string;
}> {
  return (Object.keys(PKI_ALERTS) as PkiAlertKind[]).map((k) => ({
    key: k, scope: PKI_ALERTS[k].scope, severity: PKI_ALERTS[k].severity, title: PKI_ALERTS[k].title,
    message: PKI_ALERTS[k].message, fr: PKI_ALERTS_FR[k], i18nKey: `apple.alerts.${k}`,
  }));
}

// The kinds of the dynamic certificates are raised by the catalogue service (type only).
declare module '../../services/alertCatalog' {
  // eslint-disable-next-line @typescript-eslint/no-empty-interface
  interface CatalogAlertKinds extends Record<PkiAlertKind, true> {}
}
