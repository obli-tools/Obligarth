import { useMemo, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertTriangle, ArrowRight, Search, X } from 'lucide-react';
import {
  APPLE_FORM_GROUPS, POLICY_INSTANCE_VALUE_MAX, deleteAt, getAt, keyBadges, keysFor, numberOf, pickVariant, setAt, shortType, typeBadges, typedValueKind,
  unknownKeys,
  type AppleFormGroup, type AppleFormTypeDetail, type AppleKeyBadge, type FormPath, type JsonValue, type PayloadRefSpec, type PolicyValidationIssue,
  type SchemaEntry, type SchemaKey, type SchemaVariant,
} from '@obligarth/shared';
import { InfoTip } from '@/components/common/Tip';
import { ToggleSwitch } from '@/components/common/ToggleSwitch';
import {
  AvailabilityBadges, ChoiceField, CollapsibleDict, DateField, ExtraKeysJson, FileDataField, JsonField, KeyValueDict, NumberField,
  RepeatableCards, SecretField, SuggestField, TagsField, TextField, TriStateBoolean, chipCls, fieldCls, isJsonObject, linkBtnCls, shortJson,
  type PathFieldProps,
} from '@/components/forms';
import { trCode } from '@/utils/apiError';
import { schemaTitle, useAppleSchemaI18n } from './appleSchemaI18n';
import { useAppIdentifierOptions, useVpnUuidOptions } from './suggestionSources';
import { PayloadRefPicker, type PayloadRefCandidate } from './PayloadRefPicker';
import { CredentialTemplateField } from '@/components/pki/pkiUi';
import { CREDENTIAL_ITEM_TYPE } from '@obligarth/shared';

// =============================================================================
// The form of an Apple item (lot P0-2 §6), generated from the form of its type
// (AppleFormTypeDetail, GET /api/mdm/schema/apple/:type/form) and recursive:
//   - the keys in the order of the hints (ui.order, the instance key first),
//     then the schema's; hidden ones (ui.hidden) are never drawn but kept in
//     the value;
//   - a key holding a reference to another item of the version (payloadRefs,
//     tranche T8: the identity and the trust anchors of an enterprise Wi-Fi,
//     the S/MIME certificates of an account) is a picker of the items of the
//     version of the types it accepts (PayloadRefPicker);
//   - the values a hint names (ui.choices: the EAP methods) are chips;
//   - grouped by intention when the hints say so (the restrictions), in
//     folding sections; a search among the keys and a filter "keys set only";
//   - Apple's help in a tip, the badges of availability of each key (those
//     of the type once at the head); a key a declaration supersedes (the
//     restrictions of Apple Intelligence, Siri, the keyboard) says from which
//     version, with a link adding the declaration (the type picker opened on
//     it);
//   - the variant of the values (pickVariant) at the head; choosing one writes its values; when the variants are
//     told by an enumerated key of the type (Type of the extensible single sign-on: Redirect, Credential), each of
//     its values is a choice of its own beside the variants (Kerberos);
//   - the instance key of a collection says it names the instance (128 characters at most: a longer URL of a Web
//     Clip is refused, invalid_instance);
//   - every depth by recursion, the dictionaries folded beyond the second
//     level; the keys the schema does not know in "Other keys (JSON)".
// Every field reads and writes by path (getAt, setAt, deleteAt): the value is
// never rebuilt from the schema, so a form opened and saved without a change
// gives back the same value (same valueHash).
// =============================================================================

/** Above this many keys, the search and the filter are offered. */
const TOOLBAR_FROM = 10;
/** Dictionaries at this depth or deeper start folded. */
const FOLD_DEPTH = 2;
/** The keys of an element that name it on its card. */
const CARD_NAME_KEYS = ['Name', 'DisplayName', 'Title', 'UserDefinedName', 'Identifier', 'BundleID', 'URL', 'Type'];

type Values = Record<string, JsonValue>;

interface Ctx {
  type: string;
  detail: AppleFormTypeDetail;
  variant: SchemaVariant | null;
  root: Values;
  onChange: (root: JsonValue | undefined) => void;
  disabled: boolean;
  issues: PolicyValidationIssue[];
  /** Badges of the type itself (as JSON): not repeated on each key. */
  typeBadges: ReadonlySet<string>;
  /** Opens the picker of the types on a type (the declaration superseding a key); absent: no link. */
  onAddType?: (type: string) => void;
  /** The items of the version a reference may name, the item edited, the title of a type; absent: no picker (a
   *  reference is then edited as JSON). */
  refs?: RefContext;
}

/** What the picker of the references reads of the version (lot P0-2, tranche T8). */
export interface RefContext {
  candidates: PayloadRefCandidate[];
  selfId: string;
  typeTitle: (type: string) => string;
}

const badgeId = (b: AppleKeyBadge): string => JSON.stringify(b);

const pathText = (p: FormPath): string => p.map(String).join('.');
const childSchemaPath = (parent: string, name: string): string => (parent ? `${parent}.${name}` : name);

/** The help of a key (a variant's first). */
function helpOf(ctx: Ctx, schemaPath: string): string | undefined {
  const h = ctx.detail.help;
  const own = (k: string): string | undefined => (Object.prototype.hasOwnProperty.call(h, k) ? h[k] : undefined);
  return (ctx.variant ? own(`(${ctx.variant.id}).${schemaPath}`) : undefined) ?? own(schemaPath);
}

/** The title of a key in the console's language (a variant's first), else the schema's English, else its name. */
function titleOf(ctx: Ctx, key: SchemaKey, schemaPath: string): string {
  const english = key.title?.trim() || key.name;
  if (ctx.variant) {
    const v = schemaTitle(ctx.type, `(${ctx.variant.id}).${schemaPath}`, '');
    if (v) return v;
  }
  return schemaTitle(ctx.type, schemaPath, english);
}

/** Is a key never drawn (a hidden hint)? */
function isHidden(ctx: Ctx, schemaPath: string): boolean {
  return ctx.detail.ui[schemaPath]?.hidden === true;
}

/** The reference a key holds (payloadRefs of the type's form), undefined when it holds none. */
const refSpecOf = (ctx: Ctx, schemaPath: string): PayloadRefSpec | undefined =>
  (Object.prototype.hasOwnProperty.call(ctx.detail.payloadRefs, schemaPath) ? ctx.detail.payloadRefs[schemaPath] : undefined);

const isSecret = (ctx: Ctx, schemaPath: string): boolean =>
  Object.prototype.hasOwnProperty.call(ctx.detail.secretKeys, schemaPath) || ctx.detail.ui[schemaPath]?.widget === 'secret';

/** The keys of a dictionary in the order of the hints, then the schema's (hidden ones out). */
function orderedKeys(ctx: Ctx, keys: readonly SchemaKey[], parent: string): SchemaKey[] {
  return keys
    .map((k, i) => ({ k, i, path: childSchemaPath(parent, k.name) }))
    .filter((x) => x.k.name !== 'ANY' && !isHidden(ctx, x.path))
    .sort((a, b) => (ctx.detail.ui[a.path]?.order ?? Number.MAX_SAFE_INTEGER) - (ctx.detail.ui[b.path]?.order ?? Number.MAX_SAFE_INTEGER) || a.i - b.i)
    .map((x) => x.k);
}

/** Does a value fit what the widget of its key draws (else it is edited as JSON, unchanged)? */
function fits(ctx: Ctx, key: SchemaKey, schemaPath: string, v: JsonValue | undefined): boolean {
  if (v === undefined) return true;
  if (isSecret(ctx, schemaPath)) return true;
  if (refSpecOf(ctx, schemaPath) && ctx.refs) return true;      // the picker shows a marker, a UUID typed in, or both
  switch (key.type) {
    case 'boolean': return typeof v === 'boolean';
    case 'string': return typeof v === 'string';
    case 'integer': case 'real': return numberOf(v) !== null;
    case 'date': return typedValueKind(v) === 'date';
    case 'data': return typedValueKind(v) === 'data';
    case 'array': {
      if (!Array.isArray(v)) return false;
      const el = key.subkeys?.[0];
      if (!el) return true;
      if (el.type === 'string') return v.every((x) => typeof x === 'string');
      if (el.type === 'integer' || el.type === 'real') return v.every((x) => numberOf(x) !== null);
      if (el.type === 'dictionary') return v.every((x) => isJsonObject(x));
      if (el.type === 'array') return v.every((x) => Array.isArray(x));
      return true;
    }
    case 'dictionary': return isJsonObject(v);
    default: return true;
  }
}

/** Does a key (or one of its subkeys) match the search? */
function matches(ctx: Ctx, key: SchemaKey, schemaPath: string, needle: string, depth = 0): boolean {
  if (!needle) return true;
  if (key.name.toLowerCase().includes(needle) || (key.title ?? '').toLowerCase().includes(needle)
    || titleOf(ctx, key, schemaPath).toLowerCase().includes(needle)) return true;
  if (depth > 6 || !key.subkeys) return false;
  const el = key.type === 'array' ? key.subkeys[0] : null;
  if (el) return matches(ctx, el, childSchemaPath(schemaPath, el.name), needle, depth + 1);
  return key.subkeys.some((s) => matches(ctx, s, childSchemaPath(schemaPath, s.name), needle, depth + 1));
}

type Choices = { choices?: Array<{ value: JsonValue; label: string }> };
/** The values Apple enumerates, named by the hint when it names them (ui.choices: the EAP methods). */
const optionsOf = (key: SchemaKey, hint: Choices = {}) => (key.rangelist ?? []).map((value) => {
  const label = hint.choices?.find((c) => c.value === value || JSON.stringify(c.value) === JSON.stringify(value))?.label;
  return label !== undefined ? { value, label } : { value };
});
/** The values a hint names (ui.choices) for a key Apple does not enumerate, with their names. */
const choicesOf = (hint: Choices) => (hint.choices ?? []).map((c) => ({ value: c.value, label: c.label }));

/** The enumerated key of the type every variant fixes (Type of the extensible single sign-on), with its values: each
 *  is a choice of the variant picker for the type's own keys; null when there is none. */
function discriminatorOf(entry: SchemaEntry): { name: string; values: string[] } | null {
  const variants = entry.variants ?? [];
  if (!variants.length) return null;
  for (const k of entry.keys) {
    if (k.type !== 'string' || !k.rangelist?.length) continue;
    if (!variants.every((v) => Object.prototype.hasOwnProperty.call(v.when, k.name))) continue;
    return { name: k.name, values: k.rangelist.filter((x): x is string => typeof x === 'string') };
  }
  return null;
}

/** The identifier of an app (widget appPicker; lot P0-2, tranche T7): the Apple apps of the catalog, or typed in. */
function AppIdentifierField(props: PathFieldProps) {
  const { t } = useTranslation();
  const { options, loading } = useAppIdentifierOptions();
  return <SuggestField {...props} options={options} loading={loading} placeholder="com.example.app"
    emptyText={t('policies.form.noCatalogApp') || 'No Apple app in the catalog: type the identifier.'} />;
}

/** The VPNUUID of a per-app VPN (widget vpnUuid; lot P0-2, tranche T7): the applayer payloads of the tenant's policies,
 *  or typed in (a VPN defined later, in another policy). */
function VpnUuidField(props: PathFieldProps) {
  const { t } = useTranslation();
  const { options, loading, known } = useVpnUuidOptions();
  const v = getAt(props.root, props.path);
  return (
    <div className="space-y-1">
      <SuggestField {...props} options={options} loading={loading}
        emptyText={t('policies.form.noVpnUuid') || 'No per-app VPN in the policies of this tenant: add an App-Layer VPN, or type its VPNUUID.'} />
      {!loading && typeof v === 'string' && v !== '' && !known.has(v) && (
        <p className="text-[11px] text-amber-400">{t('policies.form.vpnUuidUnknown') || 'No App-Layer VPN of this tenant carries this VPNUUID yet.'}</p>
      )}
    </div>
  );
}

/** The widget of a key's value (not a dictionary with subkeys: that one folds, see KeyField). */
function ValueWidget({ ctx, keyDef, path, schemaPath, depth, label }: { ctx: Ctx; keyDef: SchemaKey; path: FormPath; schemaPath: string; depth: number; label: string }) {
  const { t } = useTranslation();
  const { root, onChange, disabled } = ctx;
  const hint = ctx.detail.ui[schemaPath] ?? {};
  const v = getAt(root, path);
  const common = { root, path, onChange, disabled, label };
  if (isSecret(ctx, schemaPath)) return <SecretField {...common} file={keyDef.type === 'data'} accept={hint.accept} />;
  // The template of a certificate identity (P0-3 §6): the tenant's templates, not a typed-in UUID.
  if (ctx.type === CREDENTIAL_ITEM_TYPE && schemaPath === 'templateId') return <CredentialTemplateField {...common} />;
  const refSpec = refSpecOf(ctx, schemaPath);
  if (refSpec && ctx.refs) {
    return <PayloadRefPicker {...common} spec={refSpec} candidates={ctx.refs.candidates} selfId={ctx.refs.selfId}
      typeTitle={ctx.refs.typeTitle} onAddType={ctx.onAddType} />;
  }
  if (!fits(ctx, keyDef, schemaPath, v)) {
    return (
      <div className="space-y-1">
        <p className="text-[11px] text-amber-400">{t('policies.form.asJson') || 'This value does not have the type the schema describes: it is edited as JSON.'}</p>
        <JsonField {...common} />
      </div>
    );
  }
  switch (keyDef.type) {
    case 'boolean':
      return <TriStateBoolean {...common} defaultValue={keyDef.default} />;
    case 'string':
      if (keyDef.rangelist?.length) return <ChoiceField {...common} options={optionsOf(keyDef, hint)} defaultValue={keyDef.default} />;
      if (hint.choices?.length) return <ChoiceField {...common} options={choicesOf(hint)} defaultValue={keyDef.default} />;
      if (hint.widget === 'appPicker') return <AppIdentifierField {...common} />;
      if (hint.widget === 'vpnUuid') return <VpnUuidField {...common} />;
      return (
        <TextField {...common} multiline={hint.widget === 'multiline'} format={keyDef.format}
          inputType={hint.widget === 'url' || keyDef.subtype === 'url' ? 'url' : 'text'}
          placeholder={typeof keyDef.default === 'string' ? keyDef.default : undefined}
          variables={ctx.detail.descriptor.instanceKey !== schemaPath} suggested={hint.suggestedVariables} />
      );
    case 'integer':
    case 'real':
      if (keyDef.rangelist?.length) return <ChoiceField {...common} options={optionsOf(keyDef, hint)} defaultValue={keyDef.default} />;
      if (hint.choices?.length) return <ChoiceField {...common} options={choicesOf(hint)} defaultValue={keyDef.default} />;
      return <NumberField {...common} keyType={keyDef.type} range={keyDef.range}
        placeholder={typeof keyDef.default === 'number' ? String(keyDef.default) : undefined} />;
    case 'date':
      return <DateField {...common} />;
    case 'data':
      return <FileDataField {...common} maxBytes={hint.maxBytes} accept={hint.accept} />;
    case 'array': {
      const el = keyDef.subkeys?.[0];
      const repetition = keyDef.repetition ?? el?.repetition;
      if (el && (el.type === 'string' || el.type === 'integer' || el.type === 'real')) {
        const options = el.rangelist?.length ? optionsOf(el, hint) : hint.choices?.length ? choicesOf(hint) : undefined;
        return <TagsField {...common} elementType={el.type} options={options} repetition={repetition} />;
      }
      if (el && el.type === 'dictionary' && el.subkeys?.some((s) => s.name !== 'ANY')) {
        const elPath = childSchemaPath(schemaPath, el.name);
        return (
          <RepeatableCards {...common} repetition={repetition}
            cardTitle={(_, x) => {
              if (!isJsonObject(x)) return null;
              const name = CARD_NAME_KEYS.find((k) => typeof x[k] === 'string' && x[k] !== '');
              return name ? shortJson(x[name]) : null;
            }}
            renderCard={(i) => <DictFields ctx={ctx} keys={el.subkeys!} path={[...path, i]} schemaPath={elPath} depth={depth + 1} />} />
        );
      }
      if (el && el.type === 'array') {
        // An array of arrays (the pages of the Home Screen): a card per inner array, drawn by the same widget.
        const elPath = childSchemaPath(schemaPath, el.name);
        return (
          <RepeatableCards {...common} repetition={repetition} newElement={[]}
            renderCard={(i) => <ValueWidget ctx={ctx} keyDef={el} path={[...path, i]} schemaPath={elPath} depth={depth + 1}
              label={`${label} · ${t('policies.form.element', { n: i + 1 }) || String(i + 1)}`} />} />
        );
      }
      return <JsonField {...common} />;
    }
    case 'dictionary': {
      const any = keyDef.subkeys?.find((s) => s.name === 'ANY');
      return <KeyValueDict {...common} valueType={any?.type === 'any' ? 'dictionary' : any?.type ?? 'string'} />;
    }
    default:
      return <JsonField {...common} />;
  }
}

/** "Superseded by the declaration from 26.4" on a key of the restrictions, with a link adding the declaration (the
 *  picker of the types opened on it) when the version is editable. The key is still delivered: a badge only. */
function SupersededBadge({ ctx, by }: { ctx: Ctx; by: { type: string; from: string } }) {
  const { t } = useTranslation();
  const declaration = schemaTitle(by.type, '', shortType(by.type));
  const text = t('policies.form.badge.supersededBy', { from: by.from }) || `Superseded by the declaration from ${by.from}`;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <span className="whitespace-nowrap rounded-full bg-amber-400/10 px-1.5 py-px text-[10px] text-amber-400" title={`${text}: ${declaration}`}
        data-superseded-by={by.type}>
        {text}
      </span>
      {ctx.onAddType && !ctx.disabled && (
        <button type="button" onClick={() => ctx.onAddType!(by.type)} className={`${linkBtnCls} text-[11px]`}
          aria-label={`${t('policies.form.addDeclaration') || 'Add the declaration'}: ${declaration}`}>
          {t('policies.form.addDeclaration') || 'Add the declaration'}<ArrowRight className="h-3 w-3" />
        </button>
      )}
    </span>
  );
}

/** A key: its label (title, required mark, help, badges, name) and its value; a dictionary with subkeys folds. */
function KeyField({ ctx, keyDef, path, schemaPath, depth }: { ctx: Ctx; keyDef: SchemaKey; path: FormPath; schemaPath: string; depth: number }) {
  const { t } = useTranslation();
  const title = titleOf(ctx, keyDef, schemaPath);
  const help = helpOf(ctx, schemaPath);
  const superseded = ctx.detail.ui[schemaPath]?.supersededBy;
  // A superseded key says so once: its deprecation at the same version is the same news.
  const badges = keyBadges(ctx.detail.entry, keyDef)
    .filter((b) => !ctx.typeBadges.has(badgeId(b)) && !(superseded && b.kind === 'deprecated' && b.since === superseded.from));
  const v = getAt(ctx.root, path);
  const at = pathText(path);
  const own = ctx.issues.filter((i) => i.path === at);
  const extra = (
    <>
      {help && <InfoTip content={<span className="whitespace-pre-line">{help}</span>} contentClassName="max-w-sm" />}
      <AvailabilityBadges badges={badges} />
      {superseded && <SupersededBadge ctx={ctx} by={superseded} />}
    </>
  );
  const issueList = own.length > 0 && (
    <ul className="space-y-0.5 text-[11px] text-red-400">
      {own.map((i, n) => <li key={n} className="flex items-start gap-1"><AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />{trCode(`mdm.validation.${i.code}`, i.code)}</li>)}
    </ul>
  );
  const nested = keyDef.type === 'dictionary' && keyDef.subkeys?.some((s) => s.name !== 'ANY') && !isSecret(ctx, schemaPath)
    && fits(ctx, keyDef, schemaPath, v);
  if (nested) {
    return (
      <div className="space-y-1">
        <CollapsibleDict root={ctx.root} path={path} onChange={ctx.onChange} disabled={ctx.disabled} label={title}
          title={<>{title}{keyDef.required && <span className="text-red-400"> *</span>}</>} extra={extra}
          defaultOpen={depth < FOLD_DEPTH && isJsonObject(v) && Object.keys(v).length > 0}>
          <DictFields ctx={ctx} keys={keyDef.subkeys!} path={path} schemaPath={schemaPath} depth={depth + 1} />
        </CollapsibleDict>
        {issueList}
      </div>
    );
  }
  // A boolean, a choice or a secret has its own way back to "not set"; the others get Clear once set.
  const clearable = v !== undefined && !ctx.disabled && keyDef.type !== 'boolean' && !isSecret(ctx, schemaPath) && !keyDef.rangelist?.length
    && !(refSpecOf(ctx, schemaPath) && ctx.refs) && !(keyDef.type !== 'array' && ctx.detail.ui[schemaPath]?.choices?.length);
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
        <span className="text-sm text-text-primary">{title}{keyDef.required && <span className="text-red-400" aria-hidden> *</span>}</span>
        {extra}
        <span className="font-mono text-[10px] text-text-muted break-all">{keyDef.name}</span>
        {clearable && (
          <button type="button" onClick={() => ctx.onChange(deleteAt(ctx.root, path))} className={`ml-auto ${linkBtnCls}`}
            aria-label={`${t('policies.form.clear') || 'Clear'}: ${title}`}>
            <X className="h-3.5 w-3.5" />{t('policies.form.clear') || 'Clear'}
          </button>
        )}
      </div>
      <ValueWidget ctx={ctx} keyDef={keyDef} path={path} schemaPath={schemaPath} depth={depth} label={title} />
      {path.length === 1 && ctx.detail.descriptor.instanceKey === schemaPath && <InstanceNote value={v} />}
      {issueList}
    </div>
  );
}

/** Under the instance key of a collection: the value names the instance (one artifact per value), 128 characters at
 *  most, never a variable; a longer value (the URL of a Web Clip) is refused by the server (invalid_instance). */
function InstanceNote({ value }: { value: JsonValue | undefined }) {
  const { t } = useTranslation();
  const max = POLICY_INSTANCE_VALUE_MAX;
  const long = typeof value === 'string' && value.length > max;
  return (
    <p className={`text-[11px] ${long ? 'text-red-400' : 'text-text-muted'}`} data-instance-note>
      {long
        ? (t('policies.form.instanceTooLong', { max, n: (value as string).length }) || `This value names the instance: ${max} characters at most (${(value as string).length} now). Use a shorter address, a redirection for instance.`)
        : (t('policies.form.instanceKey', { max }) || `This value names the instance: ${max} characters at most, no variable.`)}
    </p>
  );
}

/** The keys of a dictionary (the item's values at the top), then its unknown keys as JSON. */
function DictFields({ ctx, keys, path, schemaPath, depth, filter }: {
  ctx: Ctx; keys: readonly SchemaKey[]; path: FormPath; schemaPath: string; depth: number;
  /** Top level: the keys kept by the search and the filter. */
  filter?: (k: SchemaKey) => boolean;
}) {
  const ordered = orderedKeys(ctx, keys, schemaPath).filter((k) => !filter || filter(k));
  const obj = getAt(ctx.root, path);
  const unknown = unknownKeys(keys as SchemaKey[], obj);
  const known = new Set(keys.map((k) => k.name));
  return (
    <div className="space-y-3">
      {ordered.map((k) => (
        <KeyField key={k.name} ctx={ctx} keyDef={k} path={[...path, k.name]} schemaPath={childSchemaPath(schemaPath, k.name)} depth={depth} />
      ))}
      {!filter && (
        <ExtraKeysJson root={ctx.root} path={path} onChange={ctx.onChange} disabled={ctx.disabled} unknown={unknown}
          isKnown={(name) => known.has(name)} />
      )}
    </div>
  );
}

/** A folding section of a group of intention. */
function GroupSection({ title, count, open: initial, children }: { title: string; count: number; open: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(initial);
  return (
    <section className="rounded-lg bg-bg-primary/40">
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
        className="flex w-full items-center gap-2 px-2.5 py-2 text-left text-sm font-medium text-text-primary hover:text-accent coarse:min-h-10">
        <span className="flex-1">{title}</span>
        <span className="text-[11px] text-text-muted">{count}</span>
      </button>
      {open && <div className="px-2.5 pb-3">{children}</div>}
    </section>
  );
}

export function AppleItemForm({ type, detail, values, onChange, editable, issues = [], onAddType, refs }: {
  type: string;
  detail: AppleFormTypeDetail;
  values: Values;
  onChange: (values: Values) => void;
  editable: boolean;
  issues?: PolicyValidationIssue[];
  /** Opens the picker of the types on a type (the declaration superseding a key of the restrictions, a certificate a
   *  reference needs). */
  onAddType?: (type: string) => void;
  /** The items of the version the references may name (lot P0-2, tranche T8). */
  refs?: RefContext;
}) {
  const { t } = useTranslation();
  const i18nReady = useAppleSchemaI18n();
  const [q, setQ] = useState('');
  const [filledOnly, setFilledOnly] = useState(false);
  const entry = detail.entry;
  const variant = pickVariant(entry, values);
  const keys = keysFor(entry, values);
  const typeBadgeList = useMemo(() => typeBadges(entry), [entry]);
  const ctx: Ctx = {
    type, detail, variant, root: values, disabled: !editable, issues,
    onChange: (next) => onChange(isJsonObject(next) ? next : {}),
    typeBadges: new Set(typeBadgeList.map(badgeId)),
    onAddType,
    refs,
  };
  const visible = orderedKeys(ctx, keys, '');
  const needle = q.trim().toLowerCase();
  const filtering = needle !== '' || filledOnly;
  const keep = (k: SchemaKey): boolean => (!filledOnly || Object.prototype.hasOwnProperty.call(values, k.name)) && matches(ctx, k, k.name, needle);
  const shown = visible.filter(keep);

  // Groups of intention of the top-level keys (the restrictions): ungrouped keys first, then each group in order.
  const groupOfKey = (k: SchemaKey): AppleFormGroup | undefined => detail.ui[k.name]?.group;
  const grouped = shown.some((k) => groupOfKey(k) !== undefined);
  const groupTitle = (g: AppleFormGroup) => t(`policies.groups.${g}`) || g;

  const discriminator = useMemo(() => discriminatorOf(entry), [entry]);
  const chooseVariant = (id: string, own?: string) => {
    let next: JsonValue | undefined = values;
    for (const k of Object.keys(variant?.when ?? {})) next = deleteAt(next, [k]);
    const target = entry.variants?.find((x) => x.id === id);
    for (const [k, w] of Object.entries(target?.when ?? {})) next = setAt(next, [k], w);
    if (!target && discriminator && own !== undefined) next = setAt(next, [discriminator.name], own);
    ctx.onChange(next);
  };
  const ownValue = discriminator && variant === null ? values[discriminator.name] : undefined;

  return (
    <div className="space-y-3" data-i18n-ready={i18nReady}>
      {typeBadgeList.length > 0 && <div className="flex flex-wrap items-center gap-1.5"><AvailabilityBadges badges={typeBadgeList} /></div>}
      {(entry.variants?.length ?? 0) > 0 && (
        <div className="space-y-1">
          <span className="text-xs text-text-muted">{t('policies.form.variant') || 'Variant'}</span>
          <div role="radiogroup" aria-label={t('policies.form.variant') || 'Variant'} className="flex flex-wrap gap-1.5">
            {discriminator ? discriminator.values.map((x) => (
              <button key={`own-${x}`} type="button" role="radio" aria-checked={ownValue === x} disabled={!editable}
                onClick={() => chooseVariant('', x)} className={chipCls(ownValue === x)} data-variant={x}>
                {trCode(`policies.form.variantValue.${x}`, x)}
              </button>
            )) : (
              <button type="button" role="radio" aria-checked={variant === null} disabled={!editable} onClick={() => chooseVariant('')} className={chipCls(variant === null)}>
                {schemaTitle(type, '', entry.title)}
              </button>
            )}
            {entry.variants!.map((v) => (
              <button key={v.id} type="button" role="radio" aria-checked={variant?.id === v.id} disabled={!editable} onClick={() => chooseVariant(v.id)} className={chipCls(variant?.id === v.id)} data-variant={v.id}>
                {schemaTitle(type, `(${v.id})`, v.title)}
              </button>
            ))}
          </div>
        </div>
      )}
      {visible.length >= TOOLBAR_FROM && (
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-0 flex-1 sm:max-w-sm">
            <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-text-muted" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('policies.form.searchKeys') || 'Search the keys'}
              aria-label={t('policies.form.searchKeys') || 'Search the keys'} className={`${fieldCls} pl-7`} />
          </div>
          <ToggleSwitch size="sm" checked={filledOnly} onChange={setFilledOnly} label={t('policies.form.filledOnly') || 'Keys set only'} />
          {filtering && <span className="text-[11px] text-text-muted">{t('policies.form.keysShown', { n: shown.length, total: visible.length }) || `${shown.length} of ${visible.length}`}</span>}
        </div>
      )}
      {shown.length === 0 && filtering && <p className="text-sm text-text-muted">{t('policies.form.noKeyMatches') || 'No key matches.'}</p>}
      {grouped ? (
        <div className="space-y-2">
          <DictFields ctx={ctx} keys={keys} path={[]} schemaPath="" depth={0} filter={(k) => keep(k) && groupOfKey(k) === undefined} />
          {APPLE_FORM_GROUPS.map((g) => {
            const inGroup = shown.filter((k) => groupOfKey(k) === g);
            if (!inGroup.length) return null;
            return (
              <GroupSection key={`${g}-${filtering}`} title={groupTitle(g)} count={inGroup.length} open={filtering}>
                <DictFields ctx={ctx} keys={keys} path={[]} schemaPath="" depth={0} filter={(k) => keep(k) && groupOfKey(k) === g} />
              </GroupSection>
            );
          })}
          <TopLevelExtra ctx={ctx} keys={keys} />
        </div>
      ) : filtering ? (
        <>
          <DictFields ctx={ctx} keys={keys} path={[]} schemaPath="" depth={0} filter={keep} />
          <TopLevelExtra ctx={ctx} keys={keys} />
        </>
      ) : (
        <DictFields ctx={ctx} keys={keys} path={[]} schemaPath="" depth={0} />
      )}
    </div>
  );
}

/** The unknown keys of the item, when the top level is filtered or grouped (DictFields draws them otherwise). */
function TopLevelExtra({ ctx, keys }: { ctx: Ctx; keys: readonly SchemaKey[] }) {
  const known = new Set(keys.map((k) => k.name));
  return (
    <ExtraKeysJson root={ctx.root} path={[]} onChange={ctx.onChange} disabled={ctx.disabled} unknown={unknownKeys(keys as SchemaKey[], ctx.root)}
      isKnown={(name) => known.has(name)} />
  );
}
