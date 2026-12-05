import { useCallback, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react';
import {
  CREDENTIAL_DEFAULT_EKU, CREDENTIAL_SAN_KEYS, PKI_LIMITS, POLICY_VARIABLES,
  type CredentialKeyType, type CredentialPlatform, type CredentialSan, type CredentialSubject, type CredentialTemplateView, type PkiConnectorView,
} from '@obligarth/shared';
import { pkiApi } from '@/api/pki.api';
import { Button } from '@/components/common/Button';
import { Input } from '@/components/common/Input';
import { Modal } from '@/components/common/Modal';
import { ToggleSwitch } from '@/components/common/ToggleSwitch';
import { useConfirm } from '@/components/common/ConfirmDialog';
import { ChoicePill, Pill } from '@/components/mdm/apps/appsUi';
import { SortTh, nextSort, type SortState } from '@/components/mdm/updates/updatesUi';
import { pkiErrorToast, usePkiManage } from './pkiUi';

// The Templates tab of the Certificates page (P0-3 §6): the templates of the device certificates, with the number of
// published policies that cite each one, and their form: the protocol (ACME on the internal CA only, T8), the
// authority, the subject and the alternative names with the policy variables, the validity and the renewal, the key,
// the trust anchors, and the platforms (Android greyed: platform_not_supported until P0-9).

type SortKey = 'label' | 'protocol' | 'connector' | 'validity' | 'policies';

/** 'CN={{device.serial_number}}, O=Example' → [[["CN", "…"]], [["O", "Example"]]] (a comma escaped by a backslash stays). */
export function parseSubject(text: string): CredentialSubject {
  const parts = text.split(/(?<!\\),/).map((p) => p.trim()).filter(Boolean);
  return parts.map((p) => {
    const i = p.indexOf('=');
    const attr = i > 0 ? p.slice(0, i).trim() : 'CN';
    const value = (i > 0 ? p.slice(i + 1) : p).trim().replace(/\\,/g, ',');
    return [[attr, value] as [string, string]];
  });
}

export function subjectText(s: CredentialSubject): string {
  return s.map((rdn) => rdn.map(([a, v]) => `${a}=${v.replace(/,/g, '\\,')}`).join('+')).join(', ');
}

interface Draft {
  label: string;
  protocol: 'scep' | 'acme';
  connectorId: string;
  subject: string;
  san: CredentialSan;
  keyType: CredentialKeyType;
  keySize: number;
  hardwareBound: boolean;
  attest: boolean;
  validityDays: number;
  renewBeforeDays: number;
  includeCaAnchor: boolean;
  extraAnchorPem: string;
  keyExtractable: boolean;
  allowAllAppsAccess: boolean;
}

const emptyDraft = (connectorId: string): Draft => ({
  label: '', protocol: 'scep', connectorId, subject: 'CN={{device.serial_number}}', san: {}, keyType: 'RSA', keySize: 2048,
  hardwareBound: false, attest: false,
  validityDays: 365, renewBeforeDays: 30, includeCaAnchor: true, extraAnchorPem: '', keyExtractable: false, allowAllAppsAccess: false,
});

const draftOf = (x: CredentialTemplateView): Draft => ({
  label: x.label, protocol: x.protocol, connectorId: x.connectorId, subject: subjectText(x.subject), san: { ...x.san },
  keyType: x.keyType, keySize: x.keySize, hardwareBound: x.hardwareBound, attest: x.attest, validityDays: x.validityDays, renewBeforeDays: x.renewBeforeDays, includeCaAnchor: x.includeCaAnchor,
  extraAnchorPem: '', keyExtractable: x.keyExtractable, allowAllAppsAccess: x.allowAllAppsAccess,
});

export function TemplatesTab() {
  const { t } = useTranslation();
  const confirm = useConfirm();
  const canManage = usePkiManage();
  const [list, setList] = useState<CredentialTemplateView[] | null>(null);
  const [connectors, setConnectors] = useState<PkiConnectorView[]>([]);
  const [loading, setLoading] = useState(false);
  const [sort, setSort] = useState<SortState<SortKey>>({ key: 'label', dir: 'asc' });
  const [editing, setEditing] = useState<CredentialTemplateView | 'new' | null>(null);
  const [showRetired, setShowRetired] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [tpl, con] = await Promise.all([pkiApi.templates(), pkiApi.connectors()]);
      setList(tpl);
      setConnectors(con);
    } catch (err) { pkiErrorToast(err); } finally { setLoading(false); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const labelOfConnector = useCallback((id: string) => connectors.find((c) => c.id === id)?.label ?? '—', [connectors]);
  const rows = useMemo(() => (list ?? []).filter((x) => showRetired || x.state === 'active').sort((a, b) => {
    let d = 0;
    if (sort.key === 'label') d = a.label.localeCompare(b.label);
    else if (sort.key === 'protocol') d = a.protocol.localeCompare(b.protocol);
    else if (sort.key === 'connector') d = (a.connectorLabel ?? labelOfConnector(a.connectorId)).localeCompare(b.connectorLabel ?? labelOfConnector(b.connectorId));
    else if (sort.key === 'validity') d = a.validityDays - b.validityDays;
    else d = (a.policyCount ?? 0) - (b.policyCount ?? 0);
    return sort.dir === 'asc' ? d : -d;
  }), [list, sort, showRetired, labelOfConnector]);
  const onSort = (k: SortKey) => setSort(nextSort(sort, k));

  const retire = async (x: CredentialTemplateView) => {
    const ok = await confirm({
      title: t('pki.templates.retireTitle') || 'Retire the template',
      message: t('pki.templates.retireConfirm', { label: x.label }) || `${x.label} will no longer be offered to the policies.`,
      confirmLabel: t('pki.templates.retire') || 'Retire', danger: true,
    });
    if (!ok) return;
    try {
      await pkiApi.retireTemplate(x.id);
      toast.success(t('pki.templates.retired') || 'The template was retired.');
      await load();
    } catch (err) { pkiErrorToast(err); }
  };

  const usable = connectors.filter((c) => c.state !== 'retired' && c.state !== 'disabled');

  return (
    <div className="space-y-3" data-testid="pki-templates">
      <div className="flex flex-wrap items-center justify-end gap-2">
        <ChoicePill active={showRetired} onClick={() => setShowRetired(!showRetired)}>{t('pki.templates.showRetired') || 'Retired too'}</ChoicePill>
        {canManage && (
          <Button size="sm" onClick={() => setEditing('new')} disabled={usable.length === 0} data-testid="pki-template-new"
            title={usable.length === 0 ? (t('pki.templates.noConnector') || 'Create a certificate authority first.') : undefined}>
            <Plus size={14} className="mr-1" />{t('pki.templates.add') || 'New template'}
          </Button>
        )}
        <button type="button" onClick={() => void load()} aria-label={t('common.refresh') || 'Refresh'}
          className="p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-tertiary coarse:min-h-10 coarse:min-w-10">
          <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
        </button>
      </div>
      <div className="overflow-x-auto rounded-xl bg-bg-secondary">
        <table className="w-full text-sm">
          <thead className="text-xs text-text-muted">
            <tr className="text-left">
              <SortTh sort={sort} k="label" onSort={onSort} className="px-4">{t('pki.templates.label') || 'Name'}</SortTh>
              <SortTh sort={sort} k="protocol" onSort={onSort}>{t('pki.templates.protocol') || 'Protocol'}</SortTh>
              <SortTh sort={sort} k="connector" onSort={onSort}>{t('pki.templates.connector') || 'Authority'}</SortTh>
              <th className="font-medium px-3 py-2">{t('pki.templates.subject') || 'Subject'}</th>
              <SortTh sort={sort} k="validity" onSort={onSort}>{t('pki.templates.validity') || 'Validity'}</SortTh>
              <SortTh sort={sort} k="policies" onSort={onSort}>{t('pki.templates.policies') || 'Policies'}</SortTh>
              <th className="px-4 py-2" />
            </tr>
          </thead>
          <tbody>
            {list && rows.length === 0 && (
              <tr><td colSpan={7} className="px-4 py-6 text-center text-text-muted">{t('pki.templates.empty') || 'No certificate template yet.'}</td></tr>
            )}
            {rows.map((x) => (
              <tr key={x.id} className="border-t border-border/50 hover:bg-bg-tertiary" data-testid="pki-template-row">
                <td className="px-4 py-2.5 text-text-primary">
                  <span className="font-medium">{x.label}</span>
                  <span className="ml-2 inline-flex gap-1">
                    {x.platforms.map((p) => <Pill key={p} tone="gray">{t(`pki.templates.platforms.${p}`) || p}</Pill>)}
                    {x.state === 'retired' && <Pill tone="gray">{t('pki.templates.states.retired') || 'Retired'}</Pill>}
                  </span>
                </td>
                <td className="px-3 py-2.5"><Pill tone="blue">{x.protocol.toUpperCase()}</Pill></td>
                <td className="px-3 py-2.5 text-text-secondary">{x.connectorLabel ?? labelOfConnector(x.connectorId)}</td>
                <td className="px-3 py-2.5 font-mono text-xs text-text-secondary break-all">{subjectText(x.subject)}</td>
                <td className="px-3 py-2.5 text-xs text-text-secondary whitespace-nowrap">
                  {t('pki.templates.validityValue', { days: x.validityDays, renew: x.renewBeforeDays }) || `${x.validityDays} d (renewed ${x.renewBeforeDays} d before)`}
                </td>
                <td className="px-3 py-2.5 tabular-nums text-text-secondary">{x.policyCount ?? 0}</td>
                <td className="px-4 py-2.5 text-right whitespace-nowrap">
                  {canManage && x.state === 'active' && (
                    <>
                      <button type="button" onClick={() => setEditing(x)} aria-label={t('common.edit') || 'Edit'}
                        className="p-1.5 rounded text-text-muted hover:text-text-primary hover:bg-bg-hover"><Pencil size={14} /></button>
                      <button type="button" onClick={() => void retire(x)} aria-label={t('pki.templates.retire') || 'Retire'}
                        className="p-1.5 rounded text-text-muted hover:text-red-400 hover:bg-bg-hover"><Trash2 size={14} /></button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {editing && (
        <TemplateForm template={editing === 'new' ? null : editing} connectors={usable}
          onClose={() => setEditing(null)} onDone={() => { setEditing(null); void load(); }} />
      )}
    </div>
  );
}

function TemplateForm({ template, connectors, onClose, onDone }: {
  template: CredentialTemplateView | null; connectors: PkiConnectorView[]; onClose: () => void; onDone: () => void;
}) {
  const { t } = useTranslation();
  const [d, setD] = useState<Draft>(() => (template ? draftOf(template) : emptyDraft(connectors[0]?.id ?? '')));
  const [busy, setBusy] = useState(false);
  const set = (patch: Partial<Draft>) => setD((cur) => ({ ...cur, ...patch }));
  const creating = !template;
  // ACME is served by apple-edge for the internal CA only (P03-D11).
  const internalSelected = connectors.find((c) => c.id === d.connectorId)?.kind === 'internal';
  const acme = d.protocol === 'acme';
  const keySizes = d.keyType === 'RSA' ? PKI_LIMITS.rsaKeySizes : PKI_LIMITS.ecKeySizes;
  const chooseProtocol = (protocol: Draft['protocol']) => set(protocol === 'acme'
    ? { protocol, keyType: 'ECSECPrimeRandom', keySize: 256, hardwareBound: true, attest: true }
    : { protocol, keyType: 'RSA', keySize: 2048, hardwareBound: false, attest: false });
  const valid = d.label.trim() !== '' && d.connectorId !== '' && d.subject.trim() !== '' && (!acme || internalSelected)
    && keySizes.includes(d.keySize) && (!d.attest || d.hardwareBound)
    && d.validityDays >= PKI_LIMITS.validityDaysMin && d.validityDays <= PKI_LIMITS.validityDaysMax
    && d.renewBeforeDays >= PKI_LIMITS.renewBeforeDaysMin && d.renewBeforeDays < d.validityDays;

  const submit = async () => {
    setBusy(true);
    const san: CredentialSan = {};
    for (const k of CREDENTIAL_SAN_KEYS) { const v = (d.san[k] ?? '').trim(); if (v) san[k] = v; }
    const common = {
      label: d.label.trim(), subject: parseSubject(d.subject), san, keyType: d.keyType, keySize: d.keySize,
      hardwareBound: acme && d.hardwareBound, attest: acme && d.hardwareBound && d.attest, validityDays: d.validityDays,
      renewBeforeDays: d.renewBeforeDays, includeCaAnchor: d.includeCaAnchor, keyExtractable: d.keyExtractable,
      allowAllAppsAccess: d.allowAllAppsAccess, platforms: ['apple'] as CredentialPlatform[],
      ...(d.extraAnchorPem.trim() ? { extraAnchorPem: d.extraAnchorPem.trim() } : {}),
    };
    try {
      if (creating) {
        await pkiApi.createTemplate({ ...common, connectorId: d.connectorId, protocol: d.protocol, eku: [CREDENTIAL_DEFAULT_EKU] });
        toast.success(t('pki.templates.created') || 'The template was created.');
      } else {
        await pkiApi.updateTemplate(template.id, common);
        toast.success(t('pki.templates.saved') || 'The template was saved: the devices that use it receive a new certificate.');
      }
      onDone();
    } catch (err) {
      pkiErrorToast(err);
    } finally {
      setBusy(false);
    }
  };

  const sanLabel: Record<string, string> = {
    rfc822Name: t('pki.templates.san.rfc822Name') || 'E-mail (rfc822Name)',
    dNSName: t('pki.templates.san.dNSName') || 'DNS name',
    uniformResourceIdentifier: t('pki.templates.san.uniformResourceIdentifier') || 'URI',
    ntPrincipalName: t('pki.templates.san.ntPrincipalName') || 'User principal name (UPN)',
  };

  return (
    <Modal open onClose={onClose} size="2xl" title={creating ? (t('pki.templates.newTitle') || 'New certificate template') : (t('pki.templates.editTitle', { label: template.label }) || template.label)}
      footer={(
        <>
          <Button variant="secondary" onClick={onClose}>{t('common.cancel') || 'Cancel'}</Button>
          <Button onClick={() => void submit()} loading={busy} disabled={!valid} data-testid="pki-template-save">{t('common.save') || 'Save'}</Button>
        </>
      )}>
      <div className="space-y-4">
        <Input label={t('pki.templates.label') || 'Name'} value={d.label} onChange={(e) => set({ label: e.target.value })} maxLength={PKI_LIMITS.labelMax}
          data-testid="pki-template-label" />
        <div className="space-y-1.5">
          <p className="text-sm font-medium text-text-secondary">{t('pki.templates.protocol') || 'Protocol'}</p>
          <div className="flex flex-wrap gap-1.5">
            <ChoicePill active={d.protocol === 'scep'} disabled={!creating} onClick={() => chooseProtocol('scep')}>{t('pki.templates.protocols.scep') || 'SCEP'}</ChoicePill>
            <span title={internalSelected ? undefined : (t('pki.templates.acmeInternalOnly') || 'ACME is served by the internal CA only.')} data-protocol="acme">
              <ChoicePill active={acme} disabled={!creating || !internalSelected} onClick={() => chooseProtocol('acme')}>{t('pki.templates.protocols.acme') || 'ACME'}</ChoicePill>
            </span>
          </div>
          <p className="text-xs text-text-muted">{acme
            ? (t('pki.templates.acmeHint') || 'ACME: a key generated in the Secure Enclave, attested by Apple. iPhone and iPad on iOS/iPadOS 16 or later; older devices are not concerned (OS too old).')
            : (t('pki.templates.acmeInternalOnly') || 'ACME is served by the internal CA only.')}</p>
        </div>
        <div className="space-y-1.5">
          <p className="text-sm font-medium text-text-secondary">{t('pki.templates.connector') || 'Authority'}</p>
          <div className="flex flex-wrap gap-1.5">
            {connectors.map((c) => (
              <ChoicePill key={c.id} active={d.connectorId === c.id} disabled={!creating} onClick={() => set({ connectorId: c.id })}>{c.label}</ChoicePill>
            ))}
          </div>
        </div>
        <div className="space-y-1.5">
          <Input label={t('pki.templates.subject') || 'Subject'} value={d.subject} onChange={(e) => set({ subject: e.target.value })}
            placeholder="CN={{device.serial_number}}, O=Example" className="font-mono" data-testid="pki-template-subject" />
          <p className="text-xs text-text-muted">{t('pki.templates.subjectHint') || 'Attributes separated by commas (CN, O, OU, C…); a comma inside a value is written \\,.'}</p>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {CREDENTIAL_SAN_KEYS.map((k) => (
            <Input key={k} label={sanLabel[k]} value={d.san[k] ?? ''} className="font-mono" maxLength={PKI_LIMITS.sanValueMax}
              onChange={(e) => set({ san: { ...d.san, [k]: e.target.value } })} />
          ))}
        </div>
        <div className="rounded-lg bg-bg-tertiary/50 p-3 text-xs text-text-muted">
          <p>{t('pki.templates.variablesHint') || 'The subject and the alternative names take the policy variables, rendered for each device:'}</p>
          <p className="mt-1 flex flex-wrap gap-1 font-mono">{POLICY_VARIABLES.map((v) => <span key={v} className="rounded bg-bg-secondary px-1.5 py-0.5">{`{{${v}}}`}</span>)}</p>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Input type="number" label={t('pki.templates.validityDays') || 'Validity (days)'} value={d.validityDays}
            min={PKI_LIMITS.validityDaysMin} max={PKI_LIMITS.validityDaysMax} onChange={(e) => set({ validityDays: Number(e.target.value) })} />
          <Input type="number" label={t('pki.templates.renewBeforeDays') || 'Renewed before expiry (days)'} value={d.renewBeforeDays}
            min={PKI_LIMITS.renewBeforeDaysMin} max={PKI_LIMITS.renewBeforeDaysMax} onChange={(e) => set({ renewBeforeDays: Number(e.target.value) })} />
        </div>
        <div className="space-y-1.5">
          {acme && (
            <>
              <p className="text-sm font-medium text-text-secondary">{t('pki.templates.keyType') || 'Key type'}</p>
              <div className="flex flex-wrap gap-1.5" data-testid="pki-template-keytype">
                <ChoicePill active={d.keyType === 'ECSECPrimeRandom'} onClick={() => set({ keyType: 'ECSECPrimeRandom', keySize: 256 })}>{t('pki.templates.keyTypes.ec') || 'EC (P-256, P-384)'}</ChoicePill>
                <ChoicePill active={d.keyType === 'RSA'} onClick={() => set({ keyType: 'RSA', keySize: 2048 })}>{t('pki.templates.keyTypes.rsa') || 'RSA'}</ChoicePill>
              </div>
            </>
          )}
          <p className="text-sm font-medium text-text-secondary">{d.keyType === 'RSA' ? (t('pki.templates.keySize') || 'RSA key size') : (t('pki.templates.keySizeEc') || 'Curve size (bits)')}</p>
          <div className="flex flex-wrap gap-1.5">
            {keySizes.map((n) => <ChoicePill key={n} active={d.keySize === n} onClick={() => set({ keySize: n })}>{n}</ChoicePill>)}
          </div>
        </div>
        {acme && (
          <div className="space-y-2" data-testid="pki-template-acme">
            <ToggleSwitch checked={d.hardwareBound} onChange={(v) => set({ hardwareBound: v, ...(v ? {} : { attest: false }) })}
              label={t('pki.templates.hardwareBound') || 'Key bound to the device hardware (Secure Enclave)'} />
            <ToggleSwitch checked={d.attest} disabled={!d.hardwareBound} onChange={(v) => set({ attest: v })}
              label={t('pki.templates.attest') || 'Apple attestation of the device (device-attest-01)'} />
          </div>
        )}
        <div className="space-y-1.5">
          <p className="text-sm font-medium text-text-secondary">{t('pki.templates.platformsTitle') || 'Platforms'}</p>
          <div className="flex flex-wrap gap-1.5">
            <ChoicePill active onClick={() => undefined}>{t('pki.templates.platforms.apple') || 'Apple'}</ChoicePill>
            <span title={t('pki.errors.platform_not_supported') || 'Not supported on this platform yet.'} data-platform-disabled="android">
              <ChoicePill active={false} disabled onClick={() => undefined}>{t('pki.templates.platforms.android') || 'Android'}</ChoicePill>
            </span>
          </div>
          <p className="text-xs text-text-muted">{t('pki.errors.platform_not_supported') || 'Not supported on this platform yet.'}</p>
        </div>
        <div className="space-y-2">
          <ToggleSwitch checked={d.includeCaAnchor} onChange={(v) => set({ includeCaAnchor: v })}
            label={t('pki.templates.includeCaAnchor') || 'Deliver the CA as a trust anchor'} />
          <ToggleSwitch checked={d.keyExtractable} onChange={(v) => set({ keyExtractable: v })}
            label={t('pki.templates.keyExtractable') || 'Key extractable from the device'} />
          <ToggleSwitch checked={d.allowAllAppsAccess} onChange={(v) => set({ allowAllAppsAccess: v })}
            label={t('pki.templates.allowAllAppsAccess') || 'Every app may use the key'} />
        </div>
        <div className="space-y-1">
          <label className="block text-sm font-medium text-text-secondary" htmlFor="pki-extra-anchor">
            {t('pki.templates.extraAnchor') || 'Extra trust anchor (PEM, e.g. the RADIUS server CA)'}
          </label>
          {template?.hasExtraAnchor && <p className="text-xs text-text-muted">{t('pki.templates.extraAnchorKept') || 'An extra anchor is set; paste a new one to replace it.'}</p>}
          <textarea id="pki-extra-anchor" value={d.extraAnchorPem} onChange={(e) => set({ extraAnchorPem: e.target.value })} rows={4}
            spellCheck={false} placeholder="-----BEGIN CERTIFICATE-----"
            className="w-full rounded border border-border bg-bg-primary px-2 py-1.5 font-mono text-xs text-text-primary" />
        </div>
      </div>
    </Modal>
  );
}
