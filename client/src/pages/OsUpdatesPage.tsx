import { useSearchParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { BarChart3, Layers, ListChecks } from 'lucide-react';
import { PageContainer } from '@/components/common/PageContainer';
import { SegmentedTabs } from '@/components/common/SegmentedTabs';
import { AdoptionTab } from '@/components/mdm/updates/AdoptionTab';
import { CampaignsTab } from '@/components/mdm/updates/CampaignsTab';
import { CatalogTab } from '@/components/mdm/updates/CatalogTab';

// The Updates page (P0-8 §6): the adoption of the OS versions, the OS update campaigns of the Apple devices (DDM
// enforcement in rings) and the Apple release catalog. The active tab is kept in the URL (?tab=).

const TABS = ['adoption', 'campaigns', 'catalog'] as const;
type Tab = typeof TABS[number];

export function OsUpdatesPage() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const raw = params.get('tab');
  const tab: Tab = (TABS as readonly string[]).includes(raw ?? '') ? (raw as Tab) : 'adoption';
  const setTab = (next: Tab) => {
    const p = new URLSearchParams(params);
    if (next === 'adoption') p.delete('tab'); else p.set('tab', next);
    setParams(p, { replace: true });
  };

  return (
    <PageContainer className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-text-primary">{t('osUpdates.title') || 'Updates'}</h1>
        <p className="mt-1 text-sm text-text-muted">
          {t('osUpdates.subtitle') || 'The OS versions of the fleet, the update campaigns of the Apple devices, and the catalog of Apple releases.'}
        </p>
      </div>
      <SegmentedTabs<Tab>
        ariaLabel={t('osUpdates.title') || 'Updates'}
        value={tab}
        onChange={setTab}
        tabs={[
          { id: 'adoption', label: t('osUpdates.tabs.adoption') || 'Adoption', icon: <BarChart3 size={15} /> },
          { id: 'campaigns', label: t('osUpdates.tabs.campaigns') || 'Campaigns', icon: <ListChecks size={15} /> },
          { id: 'catalog', label: t('osUpdates.tabs.catalog') || 'Catalog', icon: <Layers size={15} /> },
        ]}
      />
      {tab === 'adoption' && <AdoptionTab />}
      {tab === 'campaigns' && <CampaignsTab />}
      {tab === 'catalog' && <CatalogTab />}
    </PageContainer>
  );
}
