import { useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { FileBadge, Landmark, ListChecks } from 'lucide-react';
import { PageContainer } from '@/components/common/PageContainer';
import { SegmentedTabs } from '@/components/common/SegmentedTabs';
import { ConnectorsTab } from '@/components/pki/ConnectorsTab';
import { TemplatesTab } from '@/components/pki/TemplatesTab';
import { IssuancesTab } from '@/components/pki/IssuancesTab';

// The Certificates page (P0-3 §6): the certificate authorities of the tenant (internal CA, outside SCEP / NDES), the
// templates of the device certificates, and the certificates issued to the devices. Reading needs settings or
// mdm.certificates.manage; writing mdm.certificates.manage (the server checks each call). The tab is kept in ?tab=.

const TABS = ['authorities', 'templates', 'issued'] as const;
type Tab = typeof TABS[number];

export function CertificatesPage() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const raw = params.get('tab');
  const tab: Tab = (TABS as readonly string[]).includes(raw ?? '') ? (raw as Tab) : 'authorities';
  const setTab = (next: Tab) => {
    const p = new URLSearchParams(params);
    if (next === 'authorities') p.delete('tab'); else p.set('tab', next);
    setParams(p, { replace: true });
  };

  return (
    <PageContainer className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-text-primary">{t('pki.title') || 'Certificates'}</h1>
        <p className="mt-1 text-sm text-text-muted">
          {t('pki.subtitle') || 'The certificate authorities of the tenant, the templates of the device certificates (Wi-Fi, VPN, mail), and the certificates issued to the devices.'}
        </p>
      </div>
      <SegmentedTabs<Tab>
        ariaLabel={t('pki.title') || 'Certificates'}
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'authorities', label: t('pki.tabs.authorities') || 'Authorities', icon: <Landmark size={15} /> },
          { id: 'templates', label: t('pki.tabs.templates') || 'Templates', icon: <FileBadge size={15} /> },
          { id: 'issued', label: t('pki.tabs.issued') || 'Issued certificates', icon: <ListChecks size={15} /> },
        ]}
      />
      {tab === 'authorities' && <ConnectorsTab />}
      {tab === 'templates' && <TemplatesTab />}
      {tab === 'issued' && <IssuancesTab />}
    </PageContainer>
  );
}
