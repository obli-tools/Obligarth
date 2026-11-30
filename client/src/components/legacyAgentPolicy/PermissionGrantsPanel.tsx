import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Plus, ShieldCheck, Trash2 } from 'lucide-react';
import type { AgentPermissionGrant, AgentPermissionGrantState, PolicyValidationIssue } from '@obligarth/shared';
import { LEGACY_AGENT_POLICY_LIMITS as L, isAgentPackageName } from '@obligarth/shared';
import { Button } from '@/components/common/Button';
import { ChipChoice, IssueList, fieldCls, issuesUnder } from './ui';

// The runtime permissions of the bridge policy (agent:grant[<package>/<permission>]): the bench station applies them by
// ADB whatever the role (pm grant / pm revoke), then the agent keeps them on a device it owns (agent 1.4.0). A device the
// agent only administers gets them only at the bench: its policy never carries them. One grant per package and
// permission, 64 at most; the server validates the whole list at the save.

/** The storage permissions most apps of the shops need on Android 6 to 10 (one click adds both). */
const STORAGE = ['android.permission.READ_EXTERNAL_STORAGE', 'android.permission.WRITE_EXTERNAL_STORAGE'];

export function PermissionGrantsPanel({ items, editable, issues, onChange }: {
  items: AgentPermissionGrant[]; editable: boolean; issues: PolicyValidationIssue[]; onChange: (next: AgentPermissionGrant[]) => void;
}) {
  const { t } = useTranslation();
  const [pkg, setPkg] = useState('');
  const [permission, setPermission] = useState('');
  const states: ReadonlyArray<{ id: AgentPermissionGrantState; label: string }> = [
    { id: 'granted', label: t('legacyAgentPolicy.grants.granted') || 'Granted' },
    { id: 'denied', label: t('legacyAgentPolicy.grants.denied') || 'Denied' },
    { id: 'default', label: t('legacyAgentPolicy.grants.default') || 'Left to the user' },
  ];
  const has = (p: string, perm: string) => items.some((g) => g.package === p && g.permission === perm);
  const add = (perms: string[]) => {
    const p = pkg.trim();
    const next = [...items];
    for (const perm of perms) if (!has(p, perm) && next.length < L.permissionGrants) next.push({ package: p, permission: perm, state: 'granted' });
    onChange(next);
    setPermission('');
  };
  const pkgOk = isAgentPackageName(pkg.trim());
  const permOk = permission.trim().length <= L.permissionMax && L.permissionRe.test(permission.trim());
  const full = items.length >= L.permissionGrants;

  return (
    <section className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-text-muted">{t('legacyAgentPolicy.grants.title') || 'App permissions'}</h3>
        <span className="rounded-full bg-violet-400/10 px-2 py-0.5 text-[11px] text-violet-400">{t('legacyAgentPolicy.grants.scope') || 'Bench station; then device owner, agent 1.4.0'}</span>
      </div>
      <p className="text-[11px] text-text-muted">
        {t('legacyAgentPolicy.grants.hint') || 'The bench station grants or denies these permissions by ADB on every phone it prepares, administrator or owner. On a phone the agent owns, the agent keeps them in place afterwards; a phone it only administers keeps what the bench set.'}
      </p>
      <IssueList issues={issues.filter((i) => i.path === 'permissionGrants')} />
      {items.length === 0 && <p className="text-sm text-text-muted">{t('legacyAgentPolicy.grants.none') || 'No permission managed.'}</p>}
      <div className="space-y-1">
        {items.map((g, i) => (
          <div key={`${g.package}/${g.permission}`} className="space-y-1 rounded-xl bg-bg-secondary px-3 py-2 text-sm hover:bg-bg-tertiary">
            <div className="flex flex-wrap items-center gap-2">
              <ShieldCheck className="h-4 w-4 shrink-0 text-text-muted" />
              <span className="min-w-0 truncate font-mono text-xs text-text-primary">{g.package}</span>
              <span className="min-w-0 truncate font-mono text-xs text-text-muted">{g.permission}</span>
              <div className="ml-auto flex items-center gap-2">
                <ChipChoice value={g.state} options={states} disabled={!editable}
                  onChange={(state) => onChange(items.map((x, j) => (j === i ? { ...x, state } : x)))} />
                {editable && (
                  <button type="button" className="rounded p-1 text-text-muted hover:text-red-400" aria-label={t('common.remove') || 'Remove'}
                    onClick={() => onChange(items.filter((_, j) => j !== i))}>
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>
            </div>
            <IssueList issues={issuesUnder(issues, `permissionGrants[${i}]`)} />
          </div>
        ))}
      </div>
      {editable && (
        <div className="space-y-2 rounded-xl bg-bg-secondary px-3 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <input className={`${fieldCls} max-w-xs font-mono`} value={pkg} spellCheck={false} autoComplete="off" placeholder="com.example.app"
              aria-label={t('legacyAgentPolicy.grants.package') || 'Package'} onChange={(e) => setPkg(e.target.value)} />
            <input className={`${fieldCls} max-w-sm font-mono`} value={permission} spellCheck={false} autoComplete="off" placeholder="android.permission.CAMERA"
              aria-label={t('legacyAgentPolicy.grants.permission') || 'Permission'} onChange={(e) => setPermission(e.target.value)} />
            <Button size="sm" variant="secondary" disabled={!pkgOk || !permOk || full || has(pkg.trim(), permission.trim())} onClick={() => add([permission.trim()])}>
              <Plus className="mr-1 h-3.5 w-3.5" />{t('legacyAgentPolicy.grants.add') || 'Add'}
            </Button>
            <Button size="sm" variant="ghost" disabled={!pkgOk || full || STORAGE.every((p) => has(pkg.trim(), p))} onClick={() => add(STORAGE)}>
              <Plus className="mr-1 h-3.5 w-3.5" />{t('legacyAgentPolicy.grants.addStorage') || 'Storage (read and write)'}
            </Button>
          </div>
          {pkg.trim() !== '' && !pkgOk && <p className="text-[11px] text-red-400">{t('legacyAgentPolicy.grants.packageInvalid') || 'An Android package name, such as com.example.app.'}</p>}
          {full && <p className="text-[11px] text-text-muted">{t('legacyAgentPolicy.grants.full') || '64 permissions at most.'}</p>}
        </div>
      )}
    </section>
  );
}
