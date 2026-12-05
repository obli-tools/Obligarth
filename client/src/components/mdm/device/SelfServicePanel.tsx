import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { ArrowDown, ArrowUp, Download, ExternalLink, X } from 'lucide-react';
import type { SelfServiceCatalogItem, SelfServiceItemState } from '@obligarth/shared';
import { mdmApi } from '@/api/mdm.api';
import { isStepUpHandled } from '@/api/client';
import { AppIcon } from '@/components/apps/AppIcon';
import { StateBadge } from '@/components/mdm/DeviceStateBadges';
import { apiErrorCode, apiErrorMessage, apiErrorStatus } from '@/utils/apiError';

// The self-service catalog of a device (P0-7 §4, §6): the apps an 'available' assignment offers to it, with the state
// of each (offered, requested, installing, installed, failed). The console installs an app for the user (POST, with an
// Idempotency-Key) or cancels the request (DELETE; 409 alreadyInstalled once it is on the device). An Android app of
// managed Google Play is installed from the Play Store of the device: only said here, no server action. Hidden when
// the user's team lacks the device capability mdm:apps (403 capabilityMissing) or the device offers nothing.

const TONE: Record<SelfServiceItemState, 'gray' | 'blue' | 'amber' | 'green' | 'red'> = {
  offered: 'gray', requested: 'blue', installing: 'amber', installed: 'green', failed: 'red',
};
const STATE_FALLBACK: Record<SelfServiceItemState, string> = {
  offered: 'Offered', requested: 'Requested', installing: 'Installing', installed: 'Installed', failed: 'Failed',
};

export function SelfServicePanel({ deviceId, canAct }: { deviceId: number; canAct: boolean }) {
  const { t } = useTranslation();
  const [items, setItems] = useState<SelfServiceCatalogItem[] | null>(null);
  const [hidden, setHidden] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const [desc, setDesc] = useState(false);

  const load = useCallback(() => {
    mdmApi.listSelfService(deviceId)
      .then((list) => { setItems(list); setError(null); setHidden(false); })
      .catch((err) => {
        if (apiErrorStatus(err) === 403) { setHidden(true); return; }
        setItems([]); setError(apiErrorMessage(err));
      });
  }, [deviceId]);
  useEffect(() => { setItems(null); load(); }, [load]);

  if (hidden || (items !== null && items.length === 0 && !error)) return null;

  const act = async (item: SelfServiceCatalogItem, cancel: boolean) => {
    setBusy(item.appId);
    const shared = item.appTenantId === 1;
    try {
      if (cancel) {
        await mdmApi.cancelSelfService(deviceId, item.appId, shared);
        toast.success(t('apps.selfService.cancelled') || 'Request cancelled');
      } else {
        await mdmApi.requestSelfService(deviceId, item.appId, shared);
        toast.success(t('apps.selfService.requested') || 'Install requested for the user');
      }
      load();
    } catch (err) {
      if (isStepUpHandled(err)) return;
      const code = apiErrorCode(err);
      if (code === 'alreadyInstalled') toast.error(t('errors.alreadyInstalled') || 'The app is installed already: remove it from the device instead of cancelling the request', { duration: 7000 });
      else toast.error(apiErrorMessage(err), { duration: 7000 });
      load();
    } finally { setBusy(null); }
  };

  const sorted = [...(items ?? [])].sort((a, b) => (a.name || a.identifier).localeCompare(b.name || b.identifier, undefined, { sensitivity: 'base' }) * (desc ? -1 : 1));
  const btn = 'inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-medium transition-colors disabled:opacity-50 coarse:min-h-9';

  return (
    <section className="space-y-1.5" data-testid="self-service-panel">
      <div className="flex items-center gap-2">
        <h3 className="text-sm font-semibold text-text-primary">{t('apps.selfService.title') || 'Self-service'}</h3>
        <span className="text-xs text-text-muted">{t('apps.selfService.subtitle') || 'Apps offered to this device, installed on request.'}</span>
      </div>
      {error && <p className="text-xs text-red-400">{error}</p>}
      {items === null
        ? <p className="text-xs text-text-muted">{t('common.loading') || 'Loading…'}</p>
        : sorted.length > 0 && (
          <div>
            <button type="button" onClick={() => setDesc(!desc)} className="mb-1 inline-flex items-center gap-1 text-[11px] font-medium uppercase tracking-wide text-text-muted hover:text-text-primary">
              {t('apps.name') || 'Name'}{desc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />}
            </button>
            <ul className="divide-y divide-border/40">
              {sorted.map((item) => {
                const cancellable = item.requestUuid !== null && item.state !== 'installed';
                return (
                  <li key={`${item.appTenantId}:${item.appId}`} className="flex flex-wrap items-center gap-2 rounded px-1 py-2 hover:bg-bg-hover/40"
                    data-testid={`self-service-item-${item.appId}`}>
                    <AppIcon app={item} size="sm" />
                    <div className="min-w-0 flex-1 basis-40">
                      <p className="truncate text-sm text-text-primary">{item.name || item.identifier}</p>
                      <p className="truncate font-mono text-[11px] text-text-muted">{item.identifier}</p>
                    </div>
                    <StateBadge tone={TONE[item.state]} label={t(`apps.selfService.state.${item.state}`) || STATE_FALLBACK[item.state]} />
                    {item.action === 'request' && canAct && (
                      <button type="button" disabled={busy !== null} onClick={() => void act(item, false)}
                        className={`${btn} bg-accent/15 text-accent hover:bg-accent/25`}>
                        <Download className="h-3.5 w-3.5" />{t('apps.selfService.install') || 'Install for the user'}
                      </button>
                    )}
                    {cancellable && item.action !== 'open_play' && canAct && (
                      <button type="button" disabled={busy !== null} onClick={() => void act(item, true)}
                        className={`${btn} bg-bg-tertiary text-text-muted hover:text-text-primary`}>
                        <X className="h-3.5 w-3.5" />{t('apps.selfService.cancel') || 'Cancel'}
                      </button>
                    )}
                    {item.action === 'open_play' && (
                      <span className="inline-flex items-center gap-1 text-[11px] text-text-muted" title={t('apps.selfService.openPlayHint') || 'The user installs it from the Play Store of the device (managed Google Play).'}>
                        <ExternalLink className="h-3.5 w-3.5" />{t('apps.selfService.openPlay') || 'Open in Play'}
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}
    </section>
  );
}
