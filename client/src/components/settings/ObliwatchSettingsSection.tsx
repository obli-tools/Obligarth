import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { ShieldCheck, Info } from 'lucide-react';
import toast from 'react-hot-toast';
import type { AppConfigData } from '@obligarth/shared';
import { appConfigApi } from '@/api/appConfig.api';
import { isStepUpHandled } from '@/api/client';
import { ToggleSwitch } from '@/components/common/ToggleSwitch';
import { useConfirm } from '@/components/common/ConfirmDialog';

// Settings › Obliwatch (platform administrators): the two switches of the instance (server
// integrations/obliwatch/config.ts), off by default, applied without a restart. The integration on, Obligarth declares
// to Obligate the delegations it accepts from Obliwatch; an administrator of Obligate validates each rule with a
// second factor (Delegation page). The consent of each tenant stays on its Integrations page.

type Key = 'obliwatch_integration' | 'obliwatch_delegation_allow_admin';

const ROWS: Array<{ key: Key; label: [string, string]; desc: [string, string] }> = [
  {
    key: 'obliwatch_integration',
    label: ['obliwatch.settings.integration', 'Obliwatch integration'],
    desc: ['obliwatch.settings.integrationDesc', 'Obliwatch, the security tool of the suite, may read the tenants that consent to it, receive their mobile signals and send action requests. Off: nothing answers and nothing is sent. Each tenant then gives its own consent on its Integrations page.'],
  },
  {
    key: 'obliwatch_delegation_allow_admin',
    label: ['obliwatch.settings.allowAdmin', 'Accept platform administrators through Obliwatch'],
    desc: ['obliwatch.settings.allowAdminDesc', 'An Obliwatch analyst who is a platform administrator here may send action requests on every tenant. Off: refused; analysts act through a tenant account.'],
  },
];

export function ObliwatchSettingsSection() {
  const { t } = useTranslation();
  const confirm = useConfirm();
  const [cfg, setCfg] = useState<AppConfigData | null>(null);
  const [saving, setSaving] = useState<Key | null>(null);

  const load = async () => { setCfg(await appConfigApi.getConfig().catch(() => null)); };
  useEffect(() => { load(); }, []);

  if (!cfg) return null;
  const isOn = (k: Key) => cfg[k] === 'true';

  const toggle = async (k: Key) => {
    const next = !isOn(k);
    if (k === 'obliwatch_delegation_allow_admin' && next && !(await confirm({
      message: t('obliwatch.settings.confirmAllowAdmin', 'A platform administrator sees every tenant: through Obliwatch, their requests will reach every tenant that accepts action requests. Continue?'),
      danger: true,
    }))) return;
    setSaving(k);
    try {
      const { pendingApproval } = await appConfigApi.setConfig(k, next);
      await load();
      toast.success(pendingApproval
        ? t('users.sentForApproval', 'Sent for approval to a second administrator')
        : t('common.saved', 'Saved'));
    } catch (err) {
      if (!isStepUpHandled(err)) toast.error(t('settings.failedUpdate', 'Failed to update settings'));
    } finally { setSaving(null); }
  };

  return (
    <div>
      <h2 className="mb-4 flex items-center gap-2 text-lg font-semibold text-text-primary">
        <ShieldCheck size={18} className="text-accent" />
        {t('obliwatch.settings.title', 'Obliwatch')}
      </h2>
      <div className="divide-y divide-border rounded-lg bg-bg-secondary">
        {ROWS.map((row) => (
          <div key={row.key} className={`flex items-start justify-between gap-4 p-4 ${row.key !== 'obliwatch_integration' && !isOn('obliwatch_integration') ? 'opacity-60' : ''}`}>
            <div className="min-w-0">
              <p className="text-sm font-medium text-text-primary">{t(row.label[0], row.label[1])}</p>
              <p className="mt-0.5 text-xs text-text-muted">{t(row.desc[0], row.desc[1])}</p>
            </div>
            <ToggleSwitch
              checked={isOn(row.key)}
              onChange={() => toggle(row.key)}
              disabled={saving !== null}
              ariaLabel={t(row.label[0], row.label[1])}
            />
          </div>
        ))}
        {isOn('obliwatch_integration') && (
          <div className="flex items-start gap-2 p-4 text-xs text-text-muted">
            <Info size={14} className="mt-0.5 shrink-0" />
            {t('obliwatch.settings.obligateHint', 'Obligarth declares to Obligate what it accepts from Obliwatch. Validate these rules on the Delegation page of Obligate (second factor): until then, Obliwatch cannot call Obligarth.')}
          </div>
        )}
      </div>
    </div>
  );
}
