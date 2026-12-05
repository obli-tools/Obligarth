import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Package, ShoppingBag, Smartphone } from 'lucide-react';
import type { AppCatalogEntry } from '@obligarth/shared';
import { legacyAgentApi } from '@/api/legacyAgent.api';
import { Modal } from '@/components/common/Modal';
import { SegmentedTabs } from '@/components/common/SegmentedTabs';
import { AppStoreSearch } from './AppStoreSearch';
import { InternalAppUpload } from './InternalAppUpload';
import { ApkPackagePicker } from './ApkPackagePicker';

// The modal of adding an app (P0-7 §6, T9), three tabs: the App Store (search, then a click), an internal app (an IPA
// sent and checked), and an APK of the bridge agent, offered only when the tenant has devices of the bridge agent.

type Tab = 'store' | 'internal' | 'apk';

export function AddAppModal({ onClose, onCreated, onOpen }: {
  onClose: () => void; onCreated: (a: AppCatalogEntry) => void; onOpen: (appId: number) => void;
}) {
  const { t } = useTranslation();
  const [tab, setTab] = useState<Tab>('store');
  const [bridge, setBridge] = useState(false);
  useEffect(() => {
    let live = true;
    // Any device of the bridge agent (revoked ones left out by the list); without the right to read them, no tab.
    legacyAgentApi.devices().then((l) => { if (live) setBridge(l.length > 0); }).catch(() => { if (live) setBridge(false); });
    return () => { live = false; };
  }, []);
  return (
    <Modal open onClose={onClose} size="lg" title={t('apps.add') || 'Add an app'}>
      <div className="space-y-4">
        <SegmentedTabs<Tab> value={tab} onChange={setTab} size="sm" ariaLabel={t('apps.addModal.tabs') || 'Kind of app'} tabs={[
          { id: 'store', label: t('apps.addModal.tabStore') || 'App Store', icon: <ShoppingBag className="h-4 w-4" /> },
          { id: 'internal', label: t('apps.addModal.tabInternal') || 'Internal app (IPA)', icon: <Smartphone className="h-4 w-4" /> },
          { id: 'apk', label: t('apps.addModal.tabApk') || 'APK (bridge agent)', icon: <Package className="h-4 w-4" />, hidden: !bridge },
        ]} />
        {tab === 'store' && <AppStoreSearch onCreated={onCreated} onOpen={onOpen} />}
        {tab === 'internal' && <InternalAppUpload onCreated={(out) => onCreated(out.app)} />}
        {tab === 'apk' && bridge && <ApkPackagePicker onCreated={(out) => onCreated(out.app)} />}
      </div>
    </Modal>
  );
}
