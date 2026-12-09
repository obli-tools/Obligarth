import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { PackageX, Plus, Trash2 } from 'lucide-react';
import type {
  AgentKiosk, AgentRequiredApp, LegacyAgentRequiredAppPackageView, LegacyAgentRequiredAppsTenantView, PolicyValidationIssue,
} from '@obligarth/shared';
import { LEGACY_AGENT_POLICY_LIMITS as L, isAgentPackageName, isReservedRemovedAppPackage, kioskTilePackages } from '@obligarth/shared';
import { legacyAgentApi } from '@/api/legacyAgent.api';
import { Button } from '@/components/common/Button';
import { IssueList, fieldCls, issuesUnder } from './ui';

// The apps to remove of the bridge policy (agent:removedApp[<package>]): server-side only, never sent to the agent. Each
// entry is a package name; the job legacy-agent.required-apps queues app.uninstall where the last inventory shows the
// app and it is not a system app (the guards of the required apps, a budget of its own), and the bench station removes it
// by ADB before it installs, system apps included (said in the intro: the two paths differ there). A package the
// section's Knox list uninstallBlocked holds is refused (as the server does). A package a device must also have (required by another policy or the catalog) is never removed:
// required wins. No write here: the list is saved with the draft of the policy. The names suggested are those of the
// tenant's APK store (the only list of packages the editor already reads); any other name is typed.

const SUGGESTIONS = 8;

export function RemovedAppsPanel({ items, required, uninstallBlocked, kiosk, editable, issues, onChange }: {
  items: string[]; required: AgentRequiredApp[];
  /** The Knox list uninstallBlocked of the same section: a package it holds cannot be removed. */
  uninstallBlocked: string[];
  kiosk: AgentKiosk | null | undefined; editable: boolean; issues: PolicyValidationIssue[];
  onChange: (next: string[]) => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState('');
  // null: not loaded (or not readable by this member: mdm.policies.manage): no suggestion, the name is typed.
  const [packages, setPackages] = useState<LegacyAgentRequiredAppPackageView[] | null>(null);
  const [tenant, setTenant] = useState<LegacyAgentRequiredAppsTenantView | null>(null);
  useEffect(() => {
    let live = true;
    legacyAgentApi.requiredAppPackages().then((p) => { if (live) setPackages(p); }).catch(() => { if (live) setPackages(null); });
    legacyAgentApi.requiredAppsTenant().then((v) => { if (live) setTenant(v); }).catch(() => { /* the banner only */ });
    return () => { live = false; };
  }, []);
  const labelOf = useMemo(() => {
    const m = new Map<string, string>();
    for (const p of packages ?? []) if (p.label && !m.has(p.packageName)) m.set(p.packageName, p.label);
    return m;
  }, [packages]);
  const listed = useMemo(() => new Set(items.map((p) => p.toLowerCase())), [items]);
  const requiredSet = useMemo(() => new Set(required.map((r) => r.packageName.toLowerCase())), [required]);
  const blockedSet = useMemo(() => new Set(uninstallBlocked.map((b) => b.toLowerCase())), [uninstallBlocked]);
  const reserved = (p: string) => isReservedRemovedAppPackage(p, { kioskEnabled: kiosk?.enabled === true, tilePackages: kioskTilePackages(kiosk) });

  const typed = name.trim();
  const why = typed === '' ? null
    : !isAgentPackageName(typed) ? (t('legacyAgentPolicy.removedApps.packageInvalid') || 'An Android package name, such as com.example.app.')
      : reserved(typed) ? (t('legacyAgentPolicy.removedApps.packageReserved') || 'This package is never removed: the agent, the system, Knox, Settings, or an app of the kiosk.')
        : requiredSet.has(typed.toLowerCase()) ? (t('legacyAgentPolicy.removedApps.alsoRequired') || 'This policy requires this app: remove it from the required apps first.')
          : blockedSet.has(typed.toLowerCase()) ? (t('legacyAgentPolicy.removedApps.uninstallBlocked') || 'This policy blocks the uninstall of this package (Knox): remove it from that list first.')
            : listed.has(typed.toLowerCase()) ? (t('legacyAgentPolicy.removedApps.already') || 'Already in the list.') : null;
  const full = items.length >= L.removedApps;
  const add = (p: string) => { onChange([...items, p]); setName(''); };
  // The names of the tenant's store not yet listed, filtered by what is typed (a few hundred rows at most: no memo).
  const suggestions = (() => {
    const q = typed.toLowerCase();
    const seen = new Set<string>();
    const out: Array<{ packageName: string; label: string | null }> = [];
    for (const p of packages ?? []) {
      const k = p.packageName.toLowerCase();
      if (seen.has(k) || listed.has(k) || requiredSet.has(k) || blockedSet.has(k) || reserved(p.packageName)) continue;
      if (q && !k.includes(q) && !(p.label ?? '').toLowerCase().includes(q)) continue;
      seen.add(k);
      out.push({ packageName: p.packageName, label: p.label });
    }
    return out.sort((a, b) => a.packageName.localeCompare(b.packageName)).slice(0, SUGGESTIONS);
  })();

  return (
    <div className="space-y-2">
      <p className="text-xs text-text-muted">
        {t('legacyAgentPolicy.removedApps.intro') || 'The server uninstalls these apps from the devices of the policy where the last inventory shows them (app.uninstall), with the guards of the required apps and a pace of its own (at most 50 per tenant every 10 minutes and 50 in progress at once); silent with Knox, otherwise Android asks the user. Remotely, a system app is never removed (see the Knox list of disabled apps). At the bench, the station removes these packages by ADB before it installs, system apps included (for the user of the device): list a system package only if the bench must remove it. An app a device must have (required by another policy or the catalog) is never removed.'}
      </p>
      {tenant?.appsLimited && (
        <p role="status" className="rounded-lg bg-amber-400/10 px-3 py-2 text-xs text-amber-400">
          {t('legacyAgentPolicy.removedApps.tenant.appsLimited') || 'The privacy profile of this tenant limits the apps inventory to the managed apps: an app the server did not install is not seen, so it is not removed remotely while the profile is set to « managed apps only » (the bench station still removes it).'}
        </p>
      )}
      {tenant && tenant.restriction.level !== 'none' && (
        <p role="status" className="rounded-lg bg-amber-400/10 px-3 py-2 text-xs text-amber-400">
          {tenant.restriction.scope === 'all'
            ? (t('legacyAgentPolicy.removedApps.tenant.restrictedAll') || 'The restrictions matrix of this tenant asks for a person on legacy_agent.apps: no app is removed automatically.')
            : (t('legacyAgentPolicy.removedApps.tenant.restrictedPartial') || 'The restrictions matrix of this tenant asks for a person on legacy_agent.apps for some devices or groups: no app is removed automatically on them.')}
        </p>
      )}
      <IssueList issues={issues.filter((i) => i.path === 'removedApps')} />
      {items.length === 0 ? <p className="text-sm text-text-muted">{t('legacyAgentPolicy.removedApps.none') || 'No app to remove.'}</p> : (
        <ul className="divide-y divide-border/50 rounded-xl bg-bg-secondary">
          {items.map((p, i) => (
            <li key={`${p}-${i}`} className="px-3 py-2 text-sm hover:bg-bg-tertiary">
              <div className="flex flex-wrap items-center gap-2">
                <PackageX className="h-4 w-4 shrink-0 text-text-muted" />
                {labelOf.get(p) && <span className="text-text-primary">{labelOf.get(p)}</span>}
                <span className={`min-w-0 truncate font-mono ${labelOf.get(p) ? 'text-[11px] text-text-muted' : 'text-xs text-text-primary'}`}>{p}</span>
                {requiredSet.has(p.toLowerCase()) && (
                  <span className="rounded-full bg-amber-400/10 px-2 py-0.5 text-[11px] text-amber-400">{t('legacyAgentPolicy.removedApps.requiredBadge') || 'Also required'}</span>
                )}
                {editable && (
                  <button type="button" className="ml-auto rounded p-1.5 text-text-muted hover:text-red-400" aria-label={t('common.remove') || 'Remove'}
                    onClick={() => onChange(items.filter((_, j) => j !== i))}><Trash2 className="h-4 w-4" /></button>
                )}
              </div>
              <IssueList issues={issuesUnder(issues, `removedApps[${i}]`)} />
            </li>
          ))}
        </ul>
      )}
      {editable && (
        <div className="space-y-2 rounded-xl bg-bg-secondary px-3 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <input className={`${fieldCls} max-w-sm font-mono`} value={name} spellCheck={false} autoComplete="off" placeholder="com.example.app"
              aria-label={t('legacyAgentPolicy.removedApps.package') || 'Package'} onChange={(e) => setName(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Enter' && typed !== '' && !why && !full) { e.preventDefault(); add(typed); } }} />
            <Button size="sm" variant="secondary" disabled={typed === '' || !!why || full} onClick={() => add(typed)}>
              <Plus className="mr-1 h-3.5 w-3.5" />{t('legacyAgentPolicy.removedApps.add') || 'Add an app to remove'}
            </Button>
          </div>
          {why && <p className="text-[11px] text-red-400">{why}</p>}
          {full && <p className="text-[11px] text-text-muted">{t('legacyAgentPolicy.removedApps.full') || '64 apps at most.'}</p>}
          {!full && suggestions.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-text-muted">{t('legacyAgentPolicy.removedApps.suggestions') || 'Packages of this tenant'}</span>
              {suggestions.map((s) => (
                <button key={s.packageName} type="button" title={s.packageName} onClick={() => add(s.packageName)}
                  className="rounded-full bg-bg-tertiary px-2.5 py-1 text-xs text-text-muted hover:text-text-primary coarse:py-2">
                  {s.label ? `${s.label} · ` : ''}<span className="font-mono text-[11px]">{s.packageName}</span>
                </button>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
