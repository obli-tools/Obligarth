import { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { Check, Eye, EyeOff, Maximize2, PackageOpen, Wifi, X } from 'lucide-react';
import {
  LEGACY_AGENT_TOKEN_BOUNDS, SITE_PROVISIONING_DEFAULTS, SITE_PROVISIONING_WIFI_LIMITS as W, type SiteDetail, type SiteProvisioningPolicyWifi, type SiteProvisioningQr,
  type SiteProvisioningWifi, type SiteProvisioningWifiSecurity,
} from '@obligarth/shared';
import { sitesApi } from '@/api/sites.api';
import { Modal } from '@/components/common/Modal';
import { Button } from '@/components/common/Button';
import { SegmentedTabs } from '@/components/common/SegmentedTabs';
import { ToggleSwitch } from '@/components/common/ToggleSwitch';
import { anonymize } from '@/utils/anonymize';
import { apiErrorMessage } from '@/utils/apiError';

// "New phone (provisioning QR code)" on the page of a site (agent 1.5.7): the QR code Android's setup wizard reads on a
// factory-reset phone (six taps on the welcome screen). The phone joins the Wi-Fi typed here when one is given,
// downloads the agent, makes it the owner of the device, and the agent enrolls into the site on its own. An ordinary
// token of the site (1 day, 5 phones by default): the printed sheet of the site keeps working. The Wi-Fi is sent once
// to the server, which writes it in the QR code and keeps nothing of it; like every token, the QR code is shown once
// and nothing of the form survives the window.

const fieldCls = 'mt-1 w-full rounded-lg border border-border bg-bg-tertiary px-3 py-2 text-sm text-text-primary focus:border-accent focus:outline-none';
const labelCls = 'block text-xs font-medium text-text-muted';
const utf8Bytes = (s: string): number => new TextEncoder().encode(s).length;

/** Mounted while open only: a fresh form each time, the QR code and the Wi-Fi gone once closed. */
export function SiteProvisioningDialog({ site, onClose }: { site: SiteDetail; onClose: () => void }) {
  const { t, i18n } = useTranslation();
  const [form, setForm] = useState(() => ({
    label: t('sites.provisioning.defaultLabel', { code: site.code }) || `Provisioning ${site.code}`,
    days: String(SITE_PROVISIONING_DEFAULTS.days), maxUses: String(SITE_PROVISIONING_DEFAULTS.maxUses),
    ssid: '', security: 'WPA' as SiteProvisioningWifiSecurity, password: '', hidden: false,
  }));
  const [showPassword, setShowPassword] = useState(false);
  // The Wi-Fi of a policy (owner request of 20/12/2026): its passphrase written in the QR code by the server, no one
  // types it; the first network offered when there is one, the typed network otherwise.
  const [choices, setChoices] = useState<SiteProvisioningPolicyWifi[] | null>(null);
  const [wifiMode, setWifiMode] = useState<'policy' | 'typed'>('typed');
  const [choice, setChoice] = useState<SiteProvisioningPolicyWifi | null>(null);
  useEffect(() => {
    let live = true;
    sitesApi.provisioningWifi(site.id).then((list) => {
      if (!live) return;
      setChoices(list);
      if (list.length > 0) { setWifiMode('policy'); setChoice(list[0]); }
    }).catch(() => { if (live) setChoices([]); });
    return () => { live = false; };
  }, [site.id]);
  const [qr, setQr] = useState<SiteProvisioningQr | null>(null);
  const [busy, setBusy] = useState(false);
  const [full, setFull] = useState(false);
  // Escape leaves the full screen (the Modal is not mounted then).
  useEffect(() => {
    if (!full) return undefined;
    const h = (e: KeyboardEvent) => { if (e.key === 'Escape') setFull(false); };
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [full]);

  const days = Number(form.days);
  const maxUses = Number(form.maxUses);
  // No SSID: no Wi-Fi in the QR code (the technician joins a network on the phone before scanning).
  const fromPolicy = wifiMode === 'policy' && choice !== null;
  const withWifi = wifiMode === 'typed' && form.ssid.length > 0;
  const needsPassword = form.security !== 'NONE';
  const wifiValid = !withWifi || (utf8Bytes(form.ssid) <= W.ssidBytes
    && (!needsPassword || (form.password.length >= (form.security === 'WPA' ? W.passwordMin : 1) && form.password.length <= W.passwordMax)));
  const valid = form.label.trim().length > 0 && form.label.trim().length <= 100
    && Number.isInteger(days) && days >= 1 && days <= LEGACY_AGENT_TOKEN_BOUNDS.daysMax
    && Number.isInteger(maxUses) && maxUses >= 1 && maxUses <= LEGACY_AGENT_TOKEN_BOUNDS.maxUsesMax && (wifiMode === 'policy' ? fromPolicy : wifiValid);

  const create = async () => {
    setBusy(true);
    try {
      const wifi: SiteProvisioningWifi | undefined = withWifi
        ? { ssid: form.ssid, security: form.security, ...(needsPassword ? { password: form.password } : {}), ...(form.hidden ? { hidden: true } : {}) }
        : undefined;
      const out = await sitesApi.provisioningQr(site.id, {
        label: form.label.trim(), days, maxUses,
        ...(fromPolicy ? { policyWifi: { policyId: choice.policyId, ssid: choice.ssid } } : wifi ? { wifi } : {}),
      });
      // The password leaves the page as soon as the QR code holds it.
      setForm((f) => ({ ...f, password: '' }));
      setShowPassword(false);
      setQr(out);
    } catch (err) {
      toast.error(apiErrorMessage(err), { duration: 7000 });
    } finally { setBusy(false); }
  };
  const close = () => { if (!busy) { setQr(null); setFull(false); onClose(); } };

  if (!qr) {
    return (
      <Modal open onClose={close} size="md" title={t('sites.provisioning.title', { name: site.name }) || `New phone at ${site.name}`} icon={<PackageOpen className="h-5 w-5" />}
        footer={(
          <>
            <Button variant="secondary" onClick={close} disabled={busy}>{t('common.cancel') || 'Cancel'}</Button>
            <Button onClick={() => { void create(); }} loading={busy} disabled={!valid}>{t('sites.provisioning.create') || 'Show the QR code'}</Button>
          </>
        )}>
        <div className="space-y-3 text-sm">
          <p className="text-xs text-text-muted">{t('sites.provisioning.intro') || 'For a phone out of its box or reset to factory settings: it scans this QR code from its welcome screen, installs Obligarth Agent, becomes a company-owned device and enrolls into the site on its own. The printed sheet of the site keeps working.'}</p>
          <label className={labelCls}>{t('sites.sheet.label') || 'Label'}
            <input className={fieldCls} maxLength={100} value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })} /></label>
          <div className="grid grid-cols-2 gap-3">
            <label className={labelCls}>{t('sites.sheet.days') || 'Validity (days)'}
              <input className={fieldCls} type="number" min={1} max={LEGACY_AGENT_TOKEN_BOUNDS.daysMax} value={form.days} onChange={(e) => setForm({ ...form, days: e.target.value })} /></label>
            <label className={labelCls}>{t('sites.sheet.maxUses') || 'Phones (quota)'}
              <input className={fieldCls} type="number" min={1} max={LEGACY_AGENT_TOKEN_BOUNDS.maxUsesMax} value={form.maxUses} onChange={(e) => setForm({ ...form, maxUses: e.target.value })} /></label>
          </div>
          <div className="space-y-3 rounded-lg bg-bg-tertiary/40 p-3">
            <div>
              <p className="text-xs font-medium text-text-secondary">{t('sites.provisioning.wifiTitle') || 'Wi-Fi of the phone (optional)'}</p>
              {wifiMode === 'typed' && <p className="mt-0.5 text-xs text-text-muted">{t('sites.provisioning.wifiHint') || 'The phone joins this network to download the agent. Written in the QR code only: Obligarth keeps nothing of it. Leave the name empty to choose the network on the phone.'}</p>}
            </div>
            {choices !== null && choices.length > 0 && (
              <SegmentedTabs<'policy' | 'typed'> size="sm" ariaLabel={t('sites.provisioning.wifiTitle') || 'Wi-Fi of the phone (optional)'}
                value={wifiMode} onChange={setWifiMode}
                tabs={[
                  { id: 'policy', label: t('sites.provisioning.wifiPolicy') || 'Wi-Fi of a policy' },
                  { id: 'typed', label: t('sites.provisioning.wifiTyped') || 'Another network' },
                ]} />
            )}
            {wifiMode === 'policy' && choices !== null && choices.length > 0 && (
              <div>
                <p className="text-xs text-text-muted">{t('sites.provisioning.wifiPolicyHint') || 'The server writes the network and its password, kept in the policy, in the QR code: no one types them. Managing the policies is required.'}</p>
                <div className="mt-2 space-y-1">
                  {choices.map((c) => {
                    const on = choice !== null && choice.policyId === c.policyId && choice.ssid === c.ssid;
                    return (
                      <button key={`${c.policyId}|${c.ssid}`} type="button" onClick={() => setChoice(c)} aria-pressed={on}
                        className={`flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm transition-colors ${on ? 'bg-accent/10 text-text-primary' : 'text-text-secondary hover:bg-bg-tertiary'}`}>
                        <Wifi className="h-4 w-4 shrink-0 text-text-muted" />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate font-medium">{c.ssid}</span>
                          <span className="block truncate text-xs text-text-muted">{c.policyName}</span>
                        </span>
                        {on && <Check className="h-4 w-4 shrink-0 text-accent" />}
                      </button>
                    );
                  })}
                </div>
              </div>
            )}
            {wifiMode === 'typed' && (
            <label className={labelCls}>{t('sites.provisioning.ssid') || 'Network name (SSID)'}
              <input className={fieldCls} autoComplete="off" spellCheck={false} maxLength={W.ssidBytes} value={form.ssid} onChange={(e) => setForm({ ...form, ssid: e.target.value })} /></label>
            )}
            {withWifi && (
              <>
                <div>
                  <p className={labelCls}>{t('sites.provisioning.security') || 'Security'}</p>
                  <SegmentedTabs<SiteProvisioningWifiSecurity> className="mt-1" size="sm" ariaLabel={t('sites.provisioning.security') || 'Security'}
                    value={form.security} onChange={(security) => setForm({ ...form, security })}
                    tabs={[
                      { id: 'WPA', label: t('sites.provisioning.securityWpa') || 'WPA / WPA2' },
                      { id: 'WEP', label: t('sites.provisioning.securityWep') || 'WEP' },
                      { id: 'NONE', label: t('sites.provisioning.securityNone') || 'Open' },
                    ]} />
                </div>
                {needsPassword && (
                  <label className={labelCls}>{t('sites.provisioning.password') || 'Wi-Fi password'}
                    <span className="relative mt-1 block">
                      <input className={`${fieldCls} mt-0 pr-10`} type={showPassword ? 'text' : 'password'} autoComplete="new-password" spellCheck={false}
                        maxLength={W.passwordMax} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
                      <button type="button" onClick={() => setShowPassword((v) => !v)}
                        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-lg text-text-muted hover:text-text-primary"
                        aria-label={showPassword ? (t('sites.provisioning.hidePassword') || 'Hide the password') : (t('sites.provisioning.showPassword') || 'Show the password')}>
                        {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                      </button>
                    </span>
                  </label>
                )}
                <ToggleSwitch size="sm" checked={form.hidden} onChange={(hidden) => setForm({ ...form, hidden })} label={t('sites.provisioning.hidden') || 'Hidden network'} />
              </>
            )}
          </div>
        </div>
      </Modal>
    );
  }

  const expires = new Date(qr.token.expiresAt).toLocaleString(i18n.language || undefined, { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' });
  const validity = t('sites.provisioning.validUntil', { date: expires, count: qr.token.maxUses }) || `Valid until ${expires}, for ${qr.token.maxUses} phone(s).`;
  const image = (cls: string) => <img src={qr.qrPng} alt={t('sites.provisioning.qrAlt') || 'Provisioning QR code'} className={`${cls} [image-rendering:pixelated]`} />;

  if (full) {
    // Full window, white, the QR code as large as the screen allows: a dense code, read best large.
    return createPortal(
      <div className="fixed inset-0 z-[100] flex flex-col items-center justify-center gap-4 bg-white p-6 text-black" role="dialog" aria-modal="true">
        <button type="button" className="absolute right-4 top-4 rounded-full p-2 text-gray-600 hover:bg-gray-100" onClick={() => setFull(false)}
          aria-label={t('sites.screen.exitFull') || 'Leave full screen'}><X className="h-6 w-6" /></button>
        <p className="text-2xl font-bold">{anonymize(site.name)}</p>
        {image('h-[min(78vh,78vw)] w-[min(78vh,78vw)]')}
        <p className="text-lg">{validity}</p>
      </div>,
      document.body,
    );
  }

  return (
    <Modal open onClose={close} size="lg" title={t('sites.provisioning.readyTitle') || 'Scan this QR code from the welcome screen of the phone'} icon={<PackageOpen className="h-5 w-5" />}
      footer={(
        <>
          <Button variant="secondary" onClick={close}>{t('common.close') || 'Close'}</Button>
          <Button onClick={() => setFull(true)}><Maximize2 className="mr-1 h-4 w-4" />{t('sites.screen.full') || 'Full screen'}</Button>
        </>
      )}>
      <p className="mb-3 text-xs text-amber-400">
        {qr.wifi
          ? (t('sites.provisioning.onceWarningWifi') || 'The QR code is shown only once: once this window is closed, create a new one. It holds the Wi-Fi password and enrolls phones into your fleet: do not photograph it, and show it to nobody outside the company.')
          : (t('sites.provisioning.onceWarning') || 'The QR code is shown only once: once this window is closed, create a new one. It enrolls phones into your fleet: show it to nobody outside the company.')}
      </p>
      <div className="flex flex-col items-center gap-3 rounded-lg bg-white p-4 text-black">
        {image('h-[26rem] w-[26rem] max-w-full')}
        <p className="text-sm font-medium">{validity}</p>
        <p className="text-xs text-gray-500">{t('sites.provisioning.agentVersion', { version: qr.agent.versionName }) || `The phone installs Obligarth Agent ${qr.agent.versionName}.`}</p>
      </div>
      <ol className="mt-3 list-decimal space-y-1 pl-6 text-sm text-text-secondary">
        <li>{t('sites.provisioning.step1') || 'Take a phone out of its box, or reset to factory settings, and switch it on: it shows its welcome screen.'}</li>
        <li>{t('sites.provisioning.step2') || 'Tap 6 times on the same spot of the welcome screen: the QR code reader opens.'}</li>
        <li>{t('sites.provisioning.step3') || 'Point the camera at this QR code, then follow the screens of the phone.'}</li>
        <li>{t('sites.provisioning.step4') || 'Wait for the end of the setup: the notification "Obligarth Agent enrolled" appears and the phone shows up in the list of the site.'}</li>
      </ol>
    </Modal>
  );
}
