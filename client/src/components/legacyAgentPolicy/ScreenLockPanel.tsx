import { useTranslation } from 'react-i18next';
import { Lock } from 'lucide-react';
import type { AgentScreenLock, PolicyValidationIssue } from '@obligarth/shared';
import { LEGACY_AGENT_POLICY_LIMITS as L } from '@obligarth/shared';
import { IssueList, fieldCls } from './ui';

// The screen lock PIN of the bridge agent (agent:screenLock, agent 1.5.3, owner of the device only): a template of digits
// and {{variables}} the server renders per device (4 to 16 digits, pin_invalid otherwise). The agent sets it only on a
// device without a secure lock: a lock already there is never replaced. Empty: not managed.

const TEMPLATE_RE = /^(?:[0-9]|\{\{[^{}]*\}\})+$/;

export function ScreenLockPanel({ value, editable, issues, onChange }: {
  value: AgentScreenLock | undefined; editable: boolean; issues: PolicyValidationIssue[]; onChange: (next: AgentScreenLock | undefined) => void;
}) {
  const { t } = useTranslation();
  const tpl = value?.pinTemplate ?? '';
  const bad = tpl !== '' && (tpl.length > L.screenLockTemplateMax || !TEMPLATE_RE.test(tpl));
  return (
    <section className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-text-muted">{t('legacyAgentPolicy.screenLock.title') || 'Screen lock PIN'}</h3>
        <span className="rounded-full bg-violet-400/10 px-2 py-0.5 text-[11px] text-violet-400">{t('legacyAgentPolicy.screenLock.ownerOnly') || 'Device owner, agent 1.5.3'}</span>
      </div>
      <div className="space-y-1.5 rounded-xl bg-bg-secondary px-3 py-2 text-sm hover:bg-bg-tertiary">
        <div className="flex items-center gap-2">
          <Lock className="h-4 w-4 shrink-0 text-text-muted" />
          <input className={`${fieldCls} max-w-xs font-mono`} value={tpl} disabled={!editable} maxLength={L.screenLockTemplateMax} spellCheck={false}
            autoComplete="off" placeholder="01{{site.codeMag}}" aria-label={t('legacyAgentPolicy.screenLock.label') || 'PIN template'}
            onChange={(e) => { const v = e.target.value.trim(); onChange(v ? { pinTemplate: v } : undefined); }} />
        </div>
        {bad && <p className="text-[11px] text-red-400">{t('legacyAgentPolicy.screenLock.invalid') || 'Digits and variables only, 64 characters at most.'}</p>}
        <p className="text-[11px] text-text-muted">
          {t('legacyAgentPolicy.screenLock.hint') || 'Set only on a phone without a lock: a phone that already has one keeps it. Digits and variables only, 4 to 16 digits once rendered for the device (otherwise it is not sent to it).'}
        </p>
        <IssueList issues={issues} />
      </div>
    </section>
  );
}
