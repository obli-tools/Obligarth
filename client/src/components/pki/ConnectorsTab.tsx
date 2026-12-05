import { useCallback, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { Download, FlaskConical, Plus, RefreshCw, RotateCw, Server, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { PKI_CHALLENGE_MODES, type PkiChallengeMode, type PkiConnectorView } from '@obligarth/shared';
import { isPkiPendingApproval, pkiApi, type PkiDownload } from '@/api/pki.api';
import { Button } from '@/components/common/Button';
import { Input } from '@/components/common/Input';
import { Modal } from '@/components/common/Modal';
import { useConfirm } from '@/components/common/ConfirmDialog';
import { ChoicePill, Pill, expiryTone } from '@/components/mdm/apps/appsUi';
import { saveBlob } from '@/utils/download';
import { ConnectorStatePill, daysLeft, formatDay, pkiCodeText, pkiErrorToast, usePkiManage } from './pkiUi';

// The Authorities tab of the Certificates page (P0-3 §6): a card per certificate authority of the tenant, with its
// state, its expiry, its downloads (CA, CRL of the internal CA), the test, the rotation of the internal CA (an approval
// request when the tenant restricts it) and the retirement. The wizard creates the internal CA in one click, or an
// outside SCEP server (its URL, how its challenge is obtained, the NDES account) tested at once, or an EST server (T10:
// its URL, the anchors of the client PKI and the RA identity, a PKCS#12 relayed once to the device service and never
// kept by the console nor the server).

type Kind = 'internal' | 'scep_external' | 'est';

const pendingToast = (t: (k: string) => string) =>
  toast(t('pki.connectors.pendingApproval') || 'Sent to a second approver: the action runs once it is approved.');

export function ConnectorsTab() {
  const { t } = useTranslation();
  const confirm = useConfirm();
  const canManage = usePkiManage();
  const [list, setList] = useState<PkiConnectorView[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [wizard, setWizard] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try { setList(await pkiApi.connectors()); } catch (err) { pkiErrorToast(err); } finally { setLoading(false); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const run = async (id: string, fn: () => Promise<void>) => {
    setBusy(id);
    try { await fn(); } catch (err) { pkiErrorToast(err); } finally { setBusy(null); }
  };
  const save = async (d: PkiDownload) => { await saveBlob(d.blob, d.filename); };

  const test = (c: PkiConnectorView) => run(c.id, async () => {
    const r = await pkiApi.testConnector(c.id);
    if (r.ok) toast.success(t('pki.connectors.testOk') || 'The certificate authority answers.');
    else toast.error(pkiCodeText(r.code) ?? (t('pki.connectors.testFailed', { code: r.code ?? '' }) || `The test failed (${r.code ?? ''}).`), { duration: 8000 });
    await load();
  });
  const rotate = async (c: PkiConnectorView) => {
    const ok = await confirm({
      title: t('pki.connectors.rotateTitle') || 'Rotate the internal CA',
      message: t('pki.connectors.rotateConfirm', { label: c.label }) || `A new CA replaces ${c.label}: the RADIUS servers and the other relying parties must trust it. The certificates issued so far stay valid until they are renewed.`,
      confirmLabel: t('pki.connectors.rotate') || 'Rotate', danger: true,
    });
    if (!ok) return;
    await run(c.id, async () => {
      const r = await pkiApi.rotateConnector(c.id);
      if (isPkiPendingApproval(r)) pendingToast(t); else toast.success(t('pki.connectors.rotated') || 'The CA was rotated.');
      await load();
    });
  };
  const retire = async (c: PkiConnectorView) => {
    const ok = await confirm({
      title: t('pki.connectors.retireTitle') || 'Retire the certificate authority',
      message: c.kind === 'internal'
        ? (t('pki.connectors.retireInternalConfirm', { label: c.label }) || `Every certificate ${c.label} issued is revoked and its key destroyed.`)
        : (t('pki.connectors.retireConfirm', { label: c.label }) || `${c.label} will no longer issue device certificates.`),
      confirmLabel: t('pki.connectors.retire') || 'Retire', danger: true,
    });
    if (!ok) return;
    await run(c.id, async () => {
      const r = await pkiApi.retireConnector(c.id);
      if (isPkiPendingApproval(r)) pendingToast(t); else toast.success(t('pki.connectors.retired') || 'The certificate authority was retired.');
      await load();
    });
  };

  const shown = (list ?? []).slice().sort((a, b) => Number(a.state === 'retired') - Number(b.state === 'retired') || a.label.localeCompare(b.label));

  return (
    <div className="space-y-3" data-testid="pki-connectors">
      <div className="flex items-center justify-end gap-2">
        {canManage && (
          <Button size="sm" onClick={() => setWizard(true)} data-testid="pki-connector-new">
            <Plus size={14} className="mr-1" />{t('pki.connectors.add') || 'Add an authority'}
          </Button>
        )}
        <button type="button" onClick={() => void load()} aria-label={t('common.refresh') || 'Refresh'}
          className="p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-tertiary coarse:min-h-10 coarse:min-w-10">
          <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
        </button>
      </div>
      {list && shown.length === 0 && (
        <div className="rounded-xl bg-bg-secondary px-4 py-8 text-center text-sm text-text-muted">
          {t('pki.connectors.empty') || 'No certificate authority yet: create the internal CA in one click, or connect an outside SCEP server.'}
        </div>
      )}
      <div className="grid gap-3 lg:grid-cols-2">
        {shown.map((c) => {
          const left = daysLeft(c.caNotAfter);
          const retired = c.state === 'retired';
          return (
            <section key={c.id} className={`rounded-xl bg-bg-secondary p-4 space-y-3 ${retired ? 'opacity-60' : ''}`} data-testid="pki-connector-card" data-kind={c.kind}>
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <h3 className="flex items-center gap-2 font-medium text-text-primary">
                    {c.kind === 'internal' ? <ShieldCheck size={16} className="text-accent" /> : <Server size={16} className="text-text-muted" />}
                    <span className="truncate">{c.label}</span>
                  </h3>
                  <p className="mt-0.5 text-xs text-text-muted">
                    {t(`pki.connectors.kinds.${c.kind}`, { defaultValue: '' }) || c.kind}
                    {c.kind === 'scep_external' && ` · ${t(`pki.connectors.challengeModes.${c.challengeMode}`, { defaultValue: '' }) || c.challengeMode}`}
                  </p>
                </div>
                <ConnectorStatePill state={c.state} />
              </div>
              <dl className="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-xs">
                {c.estUrl && (<><dt className="text-text-muted">{t('pki.connectors.estUrl') || 'EST URL'}</dt><dd className="font-mono break-all text-text-secondary">{c.estUrl}</dd></>)}
                {c.scepUrl && (<><dt className="text-text-muted">{t('pki.connectors.scepUrl') || 'SCEP URL'}</dt><dd className="font-mono break-all text-text-secondary">{c.scepUrl}</dd></>)}
                {c.ndesUsername && (<><dt className="text-text-muted">{t('pki.connectors.ndesUsername') || 'NDES account'}</dt><dd className="text-text-secondary">{c.ndesUsername}</dd></>)}
                {c.caNotAfter && (
                  <>
                    <dt className="text-text-muted">{t('pki.connectors.expiry') || 'CA expiry'}</dt>
                    <dd className="flex items-center gap-1.5 text-text-secondary">
                      {formatDay(c.caNotAfter)}
                      {left !== null && <Pill tone={expiryTone(c.caNotAfter)}>{t('pki.connectors.daysLeft', { count: left }) || `${left} d`}</Pill>}
                    </dd>
                  </>
                )}
                {c.caSha256 && (<><dt className="text-text-muted">{t('pki.connectors.sha256') || 'SHA-256'}</dt><dd className="font-mono break-all text-text-muted">{c.caSha256.slice(0, 32)}…</dd></>)}
                <dt className="text-text-muted">{t('pki.connectors.templates') || 'Templates'}</dt>
                <dd className="text-text-secondary tabular-nums">{c.templateCount ?? 0}</dd>
              </dl>
              {c.lastErrorCode && (
                <p className="text-xs text-red-400" data-testid="pki-connector-error">
                  {pkiCodeText(c.lastErrorCode) ?? (t('pki.connectors.lastError', { code: c.lastErrorCode }) || c.lastErrorCode)}
                </p>
              )}
              {!retired && (
                <div className="flex flex-wrap gap-1.5">
                  {canManage && (
                    <Button size="sm" variant="secondary" loading={busy === c.id} onClick={() => void test(c)} data-testid="pki-connector-test">
                      <FlaskConical size={14} className="mr-1" />{t('pki.connectors.test') || 'Test'}
                    </Button>
                  )}
                  {c.caSha256 && (
                    <Button size="sm" variant="ghost" onClick={() => void run(c.id, async () => save(await pkiApi.caPem(c.id)))}>
                      <Download size={14} className="mr-1" />{t('pki.connectors.downloadCa') || 'CA'}
                    </Button>
                  )}
                  {c.kind === 'internal' && c.state === 'active' && (
                    <Button size="sm" variant="ghost" onClick={() => void run(c.id, async () => save(await pkiApi.crl(c.id)))}>
                      <Download size={14} className="mr-1" />{t('pki.connectors.downloadCrl') || 'CRL'}
                    </Button>
                  )}
                  {canManage && c.kind === 'internal' && c.state === 'active' && (
                    <Button size="sm" variant="ghost" onClick={() => void rotate(c)} data-testid="pki-connector-rotate">
                      <RotateCw size={14} className="mr-1" />{t('pki.connectors.rotate') || 'Rotate'}
                    </Button>
                  )}
                  {canManage && (
                    <Button size="sm" variant="ghost" onClick={() => void retire(c)}>
                      <Trash2 size={14} className="mr-1" />{t('pki.connectors.retire') || 'Retire'}
                    </Button>
                  )}
                </div>
              )}
            </section>
          );
        })}
      </div>
      {wizard && <ConnectorWizard onClose={() => setWizard(false)} onDone={() => { setWizard(false); void load(); }} />}
    </div>
  );
}

function ConnectorWizard({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation();
  const [kind, setKind] = useState<Kind>('internal');
  const [label, setLabel] = useState('');
  const [scepUrl, setScepUrl] = useState('');
  const [mode, setMode] = useState<PkiChallengeMode>('none');
  const [ndesUrl, setNdesUrl] = useState('');
  const [ndesUser, setNdesUser] = useState('');
  const [secret, setSecret] = useState('');
  const [estUrl, setEstUrl] = useState('');
  const [anchorPem, setAnchorPem] = useState('');
  const [raPkcs12, setRaPkcs12] = useState<{ name: string; b64: string } | null>(null);
  const [raPassword, setRaPassword] = useState('');
  const raInput = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);

  const defaultLabel = kind === 'internal' ? (t('pki.connectors.internalDefaultLabel') || 'Internal CA') : '';
  const valid = kind === 'internal'
    || (kind === 'est' && label.trim() !== '' && /^https:\/\//i.test(estUrl.trim()) && anchorPem.includes('BEGIN CERTIFICATE') && raPkcs12 !== null)
    || (kind === 'scep_external' && (label.trim() !== '' && /^https?:\/\//i.test(scepUrl.trim())
      && (mode !== 'static' || secret !== '')
      && (mode !== 'ndes' || (/^https:\/\//i.test(ndesUrl.trim()) && ndesUser.trim() !== '' && secret !== ''))));

  const pickRa = async (f: File | undefined) => {
    if (!f) return;
    if (f.size > 65536) { toast.error(t('pki.connectors.raTooLarge') || 'The PKCS#12 file is larger than 64 KiB.'); return; }
    const bytes = new Uint8Array(await f.arrayBuffer());
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    setRaPkcs12({ name: f.name, b64: btoa(bin) });
  };

  const submit = async () => {
    setBusy(true);
    try {
      const view = kind === 'internal'
        ? await pkiApi.createConnector({ kind, label: label.trim() || defaultLabel })
        : kind === 'est'
        ? await pkiApi.createConnector({ kind, label: label.trim(), estUrl: estUrl.trim(), anchorPem, raPkcs12: raPkcs12?.b64 ?? null, raPassword })
        : await pkiApi.createConnector({
          kind, label: label.trim(), scepUrl: scepUrl.trim(), challengeMode: mode,
          ndesAdminUrl: mode === 'ndes' ? ndesUrl.trim() : null, ndesUsername: mode === 'ndes' ? ndesUser.trim() : null,
          secret: mode === 'none' ? null : secret,
        });
      setSecret('');
      setRaPkcs12(null);
      setRaPassword('');
      if (view.kind === 'scep_external' || (view.kind === 'est' && view.state === 'active')) {
        // Tested at once: the NDES account and the reachability of the server.
        const r = await pkiApi.testConnector(view.id);
        if (r.ok) toast.success(t('pki.connectors.testOk') || 'The certificate authority answers.');
        else toast.error(pkiCodeText(r.code) ?? (t('pki.connectors.testFailed', { code: r.code ?? '' }) || `The test failed (${r.code ?? ''}).`), { duration: 8000 });
      } else if (view.state === 'active') {
        toast.success(t('pki.connectors.internalCreated') || 'The internal CA is ready.');
      } else if (view.lastErrorCode) {
        toast.error(pkiCodeText(view.lastErrorCode) ?? view.lastErrorCode, { duration: 8000 });
      }
      onDone();
    } catch (err) {
      pkiErrorToast(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open onClose={onClose} size="lg" title={t('pki.connectors.wizardTitle') || 'Add a certificate authority'}
      footer={(
        <>
          <Button variant="secondary" onClick={onClose}>{t('common.cancel') || 'Cancel'}</Button>
          <Button onClick={() => void submit()} loading={busy} disabled={!valid} data-testid="pki-connector-create">
            {kind === 'internal' ? (t('pki.connectors.createInternal') || 'Create the internal CA') : (t('pki.connectors.createAndTest') || 'Create and test')}
          </Button>
        </>
      )}>
      <div className="space-y-4">
        <div className="flex flex-wrap gap-1.5" role="group" aria-label={t('pki.connectors.kind') || 'Kind'}>
          <ChoicePill active={kind === 'internal'} onClick={() => setKind('internal')}>{t('pki.connectors.kinds.internal') || 'Internal CA'}</ChoicePill>
          <ChoicePill active={kind === 'scep_external'} onClick={() => setKind('scep_external')}>{t('pki.connectors.kinds.scep_external') || 'Outside SCEP server'}</ChoicePill>
          <ChoicePill active={kind === 'est'} onClick={() => setKind('est')}>{t('pki.connectors.kinds.est') || 'EST server'}</ChoicePill>
        </div>
        {kind === 'est' ? (
          <>
            <p className="text-sm text-text-muted">
              {t('pki.connectors.estHint') || 'The device service acts as the registration authority of your EST server (RFC 7030): devices enroll by SCEP, each request is checked against the template, then relayed with the RA identity.'}
            </p>
            <Input label={t('pki.connectors.label') || 'Name'} value={label} onChange={(e) => setLabel(e.target.value)} maxLength={100} data-testid="pki-connector-label" />
            <Input label={t('pki.connectors.estUrl') || 'EST URL'} value={estUrl} placeholder="https://est.example.com/.well-known/est"
              onChange={(e) => setEstUrl(e.target.value)} maxLength={500} data-testid="pki-connector-est-url" />
            <div className="space-y-1">
              <label className="block text-sm font-medium text-text-secondary" htmlFor="pki-est-anchor">
                {t('pki.connectors.estAnchor') || 'Certificate authority of your PKI (PEM)'}
              </label>
              <textarea id="pki-est-anchor" value={anchorPem} onChange={(e) => setAnchorPem(e.target.value)} rows={4} spellCheck={false}
                placeholder="-----BEGIN CERTIFICATE-----" data-testid="pki-connector-est-anchor"
                className="w-full rounded border border-border bg-bg-primary px-2 py-1.5 font-mono text-xs text-text-primary" />
            </div>
            <div className="space-y-1.5">
              <p className="text-sm font-medium text-text-secondary">{t('pki.connectors.raIdentity') || 'RA identity (PKCS#12)'}</p>
              <input ref={raInput} type="file" accept=".p12,.pfx,application/x-pkcs12" className="hidden" data-testid="pki-connector-est-ra"
                onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; void pickRa(f); }} />
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="secondary" onClick={() => raInput.current?.click()}>
                  <Upload className="w-4 h-4 mr-1" />{t('pki.connectors.raChoose') || 'Choose the PKCS#12 file'}
                </Button>
                {raPkcs12 && <Pill tone="green">{raPkcs12.name}</Pill>}
              </div>
            </div>
            <Input type="password" autoComplete="new-password" value={raPassword} onChange={(e) => setRaPassword(e.target.value)} maxLength={4096}
              label={t('pki.connectors.raPassword') || 'PKCS#12 password'} />
            <p className="text-xs text-text-muted">
              {t('pki.connectors.raHint') || 'Relayed once to the device service, which seals the key. Neither the file nor its password is kept by Obligarth or shown again.'}
            </p>
          </>
        ) : kind === 'internal' ? (
          <>
            <p className="text-sm text-text-muted">
              {t('pki.connectors.internalHint') || 'Obligarth creates a certificate authority of its own for this tenant (RSA 3072, kept sealed by the device service). Its CA and its CRL are downloaded here for the RADIUS servers.'}
            </p>
            <Input label={t('pki.connectors.label') || 'Name'} value={label} placeholder={defaultLabel} onChange={(e) => setLabel(e.target.value)} maxLength={100} data-testid="pki-connector-label" />
          </>
        ) : (
          <>
            <Input label={t('pki.connectors.label') || 'Name'} value={label} onChange={(e) => setLabel(e.target.value)} maxLength={100} data-testid="pki-connector-label" />
            <Input label={t('pki.connectors.scepUrl') || 'SCEP URL'} value={scepUrl} placeholder="https://ca.example.com/certsrv/mscep/mscep.dll"
              onChange={(e) => setScepUrl(e.target.value)} maxLength={500} />
            <div className="space-y-1.5">
              <p className="text-sm font-medium text-text-secondary">{t('pki.connectors.challengeMode') || 'Challenge'}</p>
              <div className="flex flex-wrap gap-1.5" role="group" aria-label={t('pki.connectors.challengeMode') || 'Challenge'}>
                {PKI_CHALLENGE_MODES.map((m) => (
                  <ChoicePill key={m} active={mode === m} onClick={() => setMode(m)}>{t(`pki.connectors.challengeModes.${m}`) || m}</ChoicePill>
                ))}
              </div>
              <p className="text-xs text-text-muted">{t(`pki.connectors.challengeHints.${mode}`) || ''}</p>
            </div>
            {mode === 'ndes' && (
              <>
                <Input label={t('pki.connectors.ndesAdminUrl') || 'NDES administration URL'} value={ndesUrl}
                  placeholder="https://ca.example.com/certsrv/mscep_admin/" onChange={(e) => setNdesUrl(e.target.value)} maxLength={500} />
                <Input label={t('pki.connectors.ndesUsername') || 'NDES account'} value={ndesUser} placeholder="EXAMPLE\\svc-ndes"
                  onChange={(e) => setNdesUser(e.target.value)} maxLength={256} autoComplete="off" />
              </>
            )}
            {mode !== 'none' && (
              <Input type="password" autoComplete="new-password" value={secret} onChange={(e) => setSecret(e.target.value)} maxLength={4096}
                label={mode === 'ndes' ? (t('pki.connectors.ndesPassword') || 'NDES password') : (t('pki.connectors.staticChallenge') || 'Static challenge')} />
            )}
            {mode !== 'none' && <p className="text-xs text-text-muted">{t('pki.connectors.secretHint') || 'Sealed at once and never shown again.'}</p>}
          </>
        )}
      </div>
    </Modal>
  );
}
