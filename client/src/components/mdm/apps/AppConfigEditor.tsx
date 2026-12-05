import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import { FileUp } from 'lucide-react';
import type { AppConfigIssue, AppConfigSpec, JsonValue } from '@obligarth/shared';
import { validateAppConfig } from '@obligarth/shared';
import { mdmApi } from '@/api/mdm.api';
import { SegmentedTabs } from '@/components/common/SegmentedTabs';
import { JsonField, isJsonObject } from '@/components/forms';
import { FilePickButton, errorToast } from './appsUi';
import { AppConfigFormMode } from './AppConfigFormMode';
import { AppConfigKeysMode } from './AppConfigKeysMode';
import { issueText } from './appConfigText';

// The editor of the managed configuration of an Apple app (P0-7 §6): one value (options.config, plist-compatible JSON
// with the typed markers $int, $real, $date, $data), three views of it in tabs:
//   - Form: generated from the app's AppConfig specification (GET config-spec), checked live by validateAppConfig;
//   - Keys: a typed table (string, integer, real, boolean, date, data, array, dictionary) with the policy variables;
//   - JSON: the raw value (a text that does not parse stays in the field, the value keeps its last valid state).
// Every view reads and writes the same value: switching views loses nothing. A property list (XML or binary) can be
// imported in every view (POST /api/mdm/app-config/plist-import); the keys that look like secrets are reported by
// the server and never filled in.

export type AppConfigValue = Record<string, JsonValue> | undefined;
type Mode = 'form' | 'keys' | 'json';

/** A value without the keys at the given paths (the server's notation: a.b, a[0].b), at any depth. */
function withoutPaths(v: JsonValue, paths: ReadonlySet<string>, path = ''): JsonValue {
  if (Array.isArray(v)) return v.map((x, i) => withoutPaths(x, paths, `${path}[${i}]`));
  if (!isJsonObject(v)) return v;
  const out: Record<string, JsonValue> = {};
  for (const [k, x] of Object.entries(v)) {
    const p = path ? `${path}.${k}` : k;
    if (!paths.has(p)) out[k] = withoutPaths(x, paths, p);
  }
  return out;
}

/** An empty object is no configuration. */
const normalized = (v: JsonValue | undefined): AppConfigValue => (isJsonObject(v) && Object.keys(v).length > 0 ? v : undefined);

export function AppConfigEditor({ appId, value, onChange, serverIssues = [], disabled }: {
  /** The app (its specification); absent: no Form view. */
  appId?: number;
  value: AppConfigValue;
  onChange: (v: AppConfigValue) => void;
  /** The issues of a 422 appConfigInvalid of the server, per key. */
  serverIssues?: AppConfigIssue[];
  disabled?: boolean;
}) {
  const { t } = useTranslation();
  const [spec, setSpec] = useState<AppConfigSpec | null | undefined>(appId ? undefined : null);
  const [mode, setMode] = useState<Mode | null>(null);
  const [jsonError, setJsonError] = useState(false);
  const [imported, setImported] = useState<{ keys: number; secrets: string[] } | null>(null);
  const [importing, setImporting] = useState(false);

  useEffect(() => {
    if (!appId) { setSpec(null); return; }
    let cancelled = false;
    setSpec(undefined);
    mdmApi.getConfigSpec(appId).then((s) => { if (!cancelled) setSpec(s?.spec ?? null); }).catch(() => { if (!cancelled) setSpec(null); });
    return () => { cancelled = true; };
  }, [appId]);

  // The Form view first when the app has a specification, else the Keys view.
  const current: Mode = mode ?? (spec ? 'form' : 'keys');
  const issues = useMemo(() => (spec ? validateAppConfig(spec, value ?? null) : []), [spec, value]);

  const importFile = async (file: File) => {
    setImporting(true);
    try {
      const buf = await file.arrayBuffer();
      const head = new TextDecoder().decode(new Uint8Array(buf.slice(0, 6)));
      const r = await mdmApi.importPlist(head === 'bplist' ? buf : new TextDecoder().decode(buf));
      // The imported keys replace the same keys of the value; the others stay. A key that looks like a secret is
      // reported, never filled in (a secret has no place in a managed configuration).
      const kept = withoutPaths(r.config, new Set(r.suspectSecrets)) as Record<string, JsonValue>;
      onChange(normalized({ ...(value ?? {}), ...kept }));
      setImported({ keys: Object.keys(kept).length, secrets: r.suspectSecrets });
    } catch (err) { errorToast(err); } finally { setImporting(false); }
  };

  const tabs = [
    { id: 'form' as const, label: t('apps.configEditor.modeForm') || 'Form' },
    { id: 'keys' as const, label: t('apps.configEditor.modeKeys') || 'Keys' },
    { id: 'json' as const, label: t('apps.configEditor.modeJson') || 'Advanced JSON' },
  ];
  const serverByKey = serverIssues.filter((i) => i.severity === 'error');

  return (
    <div className="space-y-2" data-testid="app-config-editor">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-semibold text-text-secondary">{t('apps.configEditor.title') || 'Managed configuration (optional, no secret)'}</span>
        {!disabled && (
          <span className="ml-auto">
            <FilePickButton accept=".plist,.xml,application/xml,text/xml,application/x-plist" onFile={(f) => void importFile(f)}
              disabled={importing} variant="ghost" testId="app-config-plist-input">
              <FileUp className="h-3.5 w-3.5" />{t('apps.configEditor.importPlist') || 'Import a plist'}
            </FilePickButton>
          </span>
        )}
      </div>
      <SegmentedTabs<Mode> fill={false} size="sm" value={current} onChange={(m) => { setMode(m); setJsonError(false); }}
        ariaLabel={t('apps.configEditor.mode') || 'View'} tabs={tabs} />
      {imported && (
        <div className="space-y-1 rounded bg-bg-tertiary px-2 py-1.5 text-[11px]" data-testid="app-config-imported">
          <p className="text-text-secondary">{t('apps.configEditor.imported', { count: imported.keys }) || `${imported.keys} key(s) imported`}</p>
          {imported.secrets.length > 0 && (
            <p className="text-amber-400" data-testid="app-config-secrets">
              {t('apps.configEditor.suspectSecrets', { keys: imported.secrets.join(', ') }) || `Left out, they look like secrets: ${imported.secrets.join(', ')}`}
            </p>
          )}
        </div>
      )}
      {serverByKey.length > 0 && (
        <ul className="space-y-0.5 rounded bg-red-500/10 px-2 py-1.5 text-[11px] text-red-400" data-testid="app-config-server-issues">
          <li className="font-medium">{t('errors.appConfigInvalid') || 'The managed configuration does not follow the AppConfig specification of the app'}</li>
          {serverByKey.map((i) => <li key={`${i.key}:${i.code}`}><span className="font-mono">{i.key}</span> · {issueText(t, i)}</li>)}
        </ul>
      )}

      {current === 'form' && (spec === undefined
        ? <p className="text-xs text-text-muted">{t('common.loading') || 'Loading…'}</p>
        : spec
          ? <AppConfigFormMode spec={spec} value={value} onChange={(v) => onChange(normalized(v))} issues={issues} disabled={disabled} />
          : (
            <p className="text-xs text-text-muted" data-testid="app-config-no-spec">
              {t('apps.configEditor.noSpec') || 'This app has no AppConfig specification: use the Keys view, or import one in the panel of the app.'}{' '}
              {appId && <Link to={`/apps?app=${appId}`} className="text-accent hover:underline">{t('apps.configEditor.openApp') || 'Open the app'}</Link>}
            </p>
          ))}
      {current === 'keys' && (
        <AppConfigKeysMode value={value} onChange={(v) => onChange(normalized(v))} issues={[...issues, ...serverByKey]} disabled={disabled} />
      )}
      {current === 'json' && (
        <div className="space-y-1">
          <JsonField root={{ config: value ?? {} }} path={['config']} rows={8} disabled={disabled} label={t('apps.configEditor.modeJson') || 'Advanced JSON'}
            onChange={(root) => {
              const v = isJsonObject(root) ? root.config : undefined;
              if (v !== undefined && !isJsonObject(v)) { setJsonError(true); return; }
              setJsonError(false);
              onChange(normalized(v));
            }} />
          {jsonError && <p className="text-[11px] text-red-400">{t('apps.options.configInvalid') || 'The managed configuration must be a JSON object.'}</p>}
        </div>
      )}
      {spec && current !== 'form' && issues.some((i) => i.severity === 'error') && (
        <p className="text-[11px] text-red-400">{t('apps.configEditor.hasErrors') || 'Some values do not follow the specification: the Form view shows them.'}</p>
      )}
    </div>
  );
}
