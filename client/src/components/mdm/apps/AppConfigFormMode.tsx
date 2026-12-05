import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { AppConfigField, AppConfigIssue, AppConfigSpec, FormPath, JsonValue } from '@obligarth/shared';
import { getAt, setAt } from '@obligarth/shared';
import {
  ChoiceField, DateField, FileDataField, JsonField, NumberField, TagsField, TextField, TriStateBoolean, linkBtnCls, shortJson,
} from '@/components/forms';
import { Pill } from './appsUi';
import { issueText, localText } from './appConfigText';

// The Form view of the managed configuration (P0-7 §6): generated from the app's AppConfig specification, group by
// group (the fields no group names come last), one field per key with the primitives of the generated forms of P0-2.
// The issues of validateAppConfig (shared) show under their field as the value changes.

type Root = Record<string, JsonValue> | undefined;

/** A real number stays a real ($real) even when it is a whole number (1.0 would otherwise go as an <integer>). */
function asReal(root: JsonValue | undefined, path: FormPath): JsonValue | undefined {
  const v = getAt(root, path);
  return typeof v === 'number' ? setAt(root, path, { $real: v }) : root;
}

export function FieldInput({ field, root, onChange, disabled }: {
  field: AppConfigField; root: Root; onChange: (root: JsonValue | undefined) => void; disabled?: boolean;
}) {
  const path: FormPath = [field.key];
  const label = localText(field.label) ?? field.key;
  const c = field.constraint ?? {};
  const range = c.min !== undefined || c.max !== undefined ? { min: c.min, max: c.max } : undefined;
  const common = { root, path, onChange, disabled, label };
  if (c.values && c.values.length > 0 && (field.type === 'string' || field.type === 'integer' || field.type === 'real')) {
    return <ChoiceField {...common} options={c.values.map((v) => ({ value: v }))} defaultValue={field.defaultValue} />;
  }
  switch (field.type) {
    case 'string': return <TextField {...common} format={c.pattern} />;
    case 'integer': return <NumberField {...common} keyType="integer" range={range} />;
    case 'real': return <NumberField {...common} keyType="real" range={range} onChange={(r) => onChange(asReal(r, path))} />;
    case 'boolean': return <TriStateBoolean {...common} defaultValue={field.defaultValue} />;
    case 'date': return <DateField {...common} />;
    case 'data': return <FileDataField {...common} />;
    case 'stringArray': return <TagsField {...common} elementType="string" />;
    case 'integerArray': return <TagsField {...common} elementType="integer" />;
    case 'dict': return <JsonField {...common} />;
  }
}

export function AppConfigFormMode({ spec, value, onChange, issues, disabled }: {
  spec: AppConfigSpec; value: Root; onChange: (v: JsonValue | undefined) => void; issues: AppConfigIssue[]; disabled?: boolean;
}) {
  const { t } = useTranslation();
  const byKey = new Map(spec.fields.map((f) => [f.key, f]));
  const grouped = new Set(spec.groups.flatMap((g) => g.keys));
  const groups: Array<{ name: string | null; fields: AppConfigField[] }> = spec.groups.map((g) => ({
    name: localText(g.name),
    fields: g.keys.map((k) => byKey.get(k)).filter((f): f is AppConfigField => !!f),
  }));
  const rest = spec.fields.filter((f) => !grouped.has(f.key));
  if (rest.length) groups.push({ name: groups.length ? (t('apps.configEditor.otherKeys') || 'Other keys') : null, fields: rest });
  const unknown = issues.filter((i) => i.code === 'unknown_key');

  const row = (f: AppConfigField): ReactNode => {
    const own = issues.filter((i) => i.key === f.key && i.severity === 'error');
    const present = value !== undefined && Object.prototype.hasOwnProperty.call(value, f.key);
    const description = localText(f.description);
    return (
      <div key={f.key} className="space-y-1 rounded px-1.5 py-1.5 hover:bg-bg-hover/40" data-testid={`app-config-field-${f.key}`}>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-sm text-text-primary">{localText(f.label) ?? f.key}</span>
          <span className="font-mono text-[11px] text-text-muted">{f.key}</span>
          {f.required && <Pill tone="amber">{t('apps.configSpec.required') || 'required'}</Pill>}
        </div>
        {description && <p className="text-[11px] text-text-muted">{description}</p>}
        <FieldInput field={f} root={value} onChange={onChange} disabled={disabled} />
        {!present && f.defaultValue !== undefined && !disabled && (
          <button type="button" className={linkBtnCls} onClick={() => onChange(setAt(value, [f.key], f.type === 'real' && typeof f.defaultValue === 'number' ? { $real: f.defaultValue } : f.defaultValue as JsonValue))}>
            {t('apps.configEditor.useDefault', { value: shortJson(f.defaultValue) }) || `Use the default value (${shortJson(f.defaultValue)})`}
          </button>
        )}
        {own.map((i) => <p key={i.code} className="text-[11px] text-red-400" data-testid="app-config-issue">{issueText(t, i)}</p>)}
      </div>
    );
  };

  return (
    <div className="space-y-3" data-testid="app-config-form">
      {groups.map((g, n) => (
        <div key={n} className="space-y-1">
          {g.name && <p className="text-xs font-semibold text-text-secondary">{g.name}</p>}
          {g.fields.map(row)}
        </div>
      ))}
      {unknown.length > 0 && (
        <p className="text-[11px] text-amber-400" data-testid="app-config-unknown">
          {t('apps.configEditor.unknownKeys', { keys: unknown.map((i) => i.key).join(', ') }) || `Not in the specification (sent all the same): ${unknown.map((i) => i.key).join(', ')}`}
        </p>
      )}
    </div>
  );
}
