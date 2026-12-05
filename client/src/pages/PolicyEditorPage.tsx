import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { AlertTriangle, Archive, ArrowLeft, CheckCircle2, FileUp, ListTree, Pencil, Plus, RefreshCw, Save, Send, Trash2 } from 'lucide-react';
import type {
  AndroidPolicySection as AndroidSectionContent, AppleFormTypeDetail, AppleFormTypeSummary, AppleItem, JsonValue,
  LegacyAgentPolicySection as LegacyAgentSectionContent, Policy, PolicyConflict, PolicyContentV1, PolicyValidationIssue, PolicyVersion, SchemaKey,
} from '@obligarth/shared';
import { POLICY_CATEGORIES, POLICY_CATEGORY_RE, POLICY_MAX_ITEMS, RAW_PROFILE_TYPE, SocketEvents, payloadRefsOf, shortType } from '@obligarth/shared';
import { mdmApi, type AppleFormSummary, type RawProfileConversion, type RawProfileImport } from '@/api/mdm.api';
import { isStepUpHandled } from '@/api/client';
import { useAuthStore } from '@/store/authStore';
import { registerSocketListener } from '@/socket/socketListeners';
import { PageContainer } from '@/components/common/PageContainer';
import { Modal } from '@/components/common/Modal';
import { Button } from '@/components/common/Button';
import { useConfirm } from '@/components/common/ConfirmDialog';
import { SegmentedTabs } from '@/components/common/SegmentedTabs';
import { ToggleSwitch } from '@/components/common/ToggleSwitch';
import { AppleItemForm, type RefContext } from '@/components/apple/AppleItemForm';
import type { PayloadRefCandidate } from '@/components/apple/PayloadRefPicker';
import { useCredentialTemplates } from '@/components/pki/pkiUi';
import { CREDENTIAL_ITEM_TYPE } from '@obligarth/shared';
import { AppleTypePicker, typeTitle } from '@/components/apple/AppleTypePicker';
import { StateBadge } from '@/components/mdm/DeviceStateBadges';
import { AssignmentsPanel, announceSubmitOutcome } from '@/components/mdm/Assignments';
import { ConflictList, ImpactConfirmDialog } from '@/components/mdm/ImpactPreview';
import { formatDateTime } from '@/components/mdm/PlatformIcon';
import { AndroidPolicySection } from '@/components/android/AndroidPolicySection';
import { LegacyAgentPolicySection } from '@/components/legacyAgentPolicy/LegacyAgentPolicySection';
import { VERSION_TONE, categoryLabel, policyStateLabel, versionStateLabel } from '@/pages/PoliciesPage';
import { apiErrorBody, apiErrorCode, apiErrorMessage, trCode } from '@/utils/apiError';

// The editor of a policy (modele-donnees-mdm §7.1, §7.2, §11.3): its envelope, its versions (a published version
// is immutable: a change is a new draft), the items of its Apple section, the validation, the impact preview and
// the publication, its assignments. The Apple items are edited by forms generated from Apple's schema (lot P0-2,
// CFG-01: AppleItemForm), with JSON as a way out, item by item: the editor reads only the summary of the catalog when
// it opens (the types, for the picker and the titles), the form of a type when an item of it is shown. In form mode
// the values of the item are the truth, in JSON mode its text; a type whose form cannot be read is edited as JSON.
// The imported profiles and the tombstones are not edited. The Android section (lot AN-C2) has forms generated from
// the catalog of the AMAPI compiler (AndroidPolicySection).

/** An Apple item on the screen: in 'form' mode, item.values is the truth; in 'json' mode, the text (parsed at the
 *  save, or when going back to the form: an error keeps the item in JSON with its message). */
interface Row { item: AppleItem; mode: 'form' | 'json'; text: string; error: string | null }

const pretty = (v: unknown): string => JSON.stringify(v ?? {}, null, 2);
/** The item id of the issues of the Android section (server: ANDROID_SECTION_ITEM). */
const ANDROID_ITEM = 'android';
/** The item id of the issues of the bridge agent's section (server: LEGACY_AGENT_SECTION_ITEM, lot PONT-POL). */
const AGENT_ITEM = 'legacyAgent';
const rowOf = (item: AppleItem): Row => ({ item, mode: 'form', text: pretty(item.values ?? {}), error: null });

/** The values of an item typed as JSON; throws with the message to show. */
function parseValues(text: string, objectMessage: string): Record<string, JsonValue> {
  const values = JSON.parse(text || '{}') as unknown;
  if (!values || typeof values !== 'object' || Array.isArray(values)) throw new Error(objectMessage);
  return values as Record<string, JsonValue>;
}
const newId = (): string => (typeof crypto.randomUUID === 'function' ? crypto.randomUUID()
  : 'xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx'.replace(/x/g, () => Math.floor(Math.random() * 16).toString(16)));
const issueText = (i: PolicyValidationIssue): string => `${trCode(`mdm.validation.${i.code}`, i.code)}${i.path ? ` (${i.path})` : ''}`;
/** Why a payload of an imported profile stayed raw: a reason of the conversion, else a code of the validation. */
const convertReasonText = (reason: string): string => trCode(`policies.convert.reason.${reason}`, trCode(`mdm.validation.${reason}`, reason));

export function PolicyEditorPage() {
  const { id } = useParams<{ id: string }>();
  const policyId = Number.parseInt(id ?? '', 10);
  const { t } = useTranslation();
  const confirm = useConfirm();
  const { isAdmin, permissions } = useAuthStore();
  const canManage = isAdmin() || (permissions?.tenantCapabilities ?? []).includes('mdm.policies.manage');

  const [policy, setPolicy] = useState<Policy | null>(null);
  const [versions, setVersions] = useState<Array<Omit<PolicyVersion, 'content'>>>([]);
  const [selected, setSelected] = useState<number | null>(null);
  const [version, setVersion] = useState<PolicyVersion | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  // The Android section (lot AN-C2): its fragment and apps, edited by the generated forms.
  const [android, setAndroid] = useState<AndroidSectionContent | undefined>(undefined);
  // The section of the bridge agent (lot PONT-POL): files, Wi-Fi, kiosk, restrictions, CAs.
  const [legacyAgent, setLegacyAgent] = useState<LegacyAgentSectionContent | undefined>(undefined);
  const [changeNote, setChangeNote] = useState('');
  const [dirty, setDirty] = useState(false);
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);
  // The summary of the Apple catalog (the types without their keys): the only catalog read when the editor opens.
  const [summary, setSummary] = useState<AppleFormSummary | null>(null);
  const [issues, setIssues] = useState<PolicyValidationIssue[]>([]);
  const [conflicts, setConflicts] = useState<PolicyConflict[]>([]);
  const [validated, setValidated] = useState(false);
  const [busy, setBusy] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  /** The type the picker opens on (the declaration superseding a key of the restrictions), null: the whole list. */
  const [addFocus, setAddFocus] = useState<string | null>(null);
  const [envelopeOpen, setEnvelopeOpen] = useState(false);
  const [publishOpen, setPublishOpen] = useState(false);
  const [imported, setImported] = useState<RawProfileImport | null>(null);
  // The result of the conversion of an imported profile into typed items (lot P0-2, tranche T9).
  const [conversion, setConversion] = useState<RawProfileConversion | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const dirtyRef = useRef(false);
  dirtyRef.current = dirty;
  // The version shown changed on the server (another administrator saved it, an approval moved its state) while
  // this screen holds unsaved changes: a banner says so, and saving asks before overwriting.
  const [changedElsewhere, setChangedElsewhere] = useState(false);
  const versionRef = useRef<PolicyVersion | null>(null);
  versionRef.current = version;
  const selectedRef = useRef<number | null>(null);
  selectedRef.current = selected;

  /** The envelope and the list of versions; `keep`: stay on the version shown when it still exists.
   *  `quiet` (a live reload): a passing failure (network, restart) keeps the editor and its unsaved changes on
   *  screen; only a real 404 says the policy is gone. */
  const loadPolicy = useCallback(async (keep: number | null = null, quiet = false): Promise<void> => {
    try {
      const [p, vs] = await Promise.all([mdmApi.getPolicy(policyId), mdmApi.listVersions(policyId)]);
      setPolicy(p);
      setVersions(vs);
      setNotFound(false);
      const wanted = keep !== null && vs.some((v) => v.version === keep) ? keep
        : p.openVersion?.version ?? p.currentVersion ?? vs[0]?.version ?? null;
      setSelected(wanted);
    } catch (err) {
      const status = (err as { response?: { status?: number } })?.response?.status;
      if (!quiet || status === 404) setNotFound(true);
    } finally {
      setLoading(false);
    }
  }, [policyId]);
  useEffect(() => { void loadPolicy(); }, [loadPolicy]);
  useEffect(() => { mdmApi.schemaSummary().then(setSummary).catch(() => setSummary({ release: { ref: '', commit: '', importedAt: '' }, types: [] })); }, []);

  const applyVersion = useCallback((v: PolicyVersion) => {
    setVersion(v);
    setRows((v.content?.sections?.apple?.items ?? []).map(rowOf));
    setAndroid(v.content?.sections?.android);
    setLegacyAgent(v.content?.sections?.legacyAgent);
    setChangeNote(v.changeNote ?? '');
    setDirty(false);
    setIssues([]);
    setConflicts([]);
    setValidated(false);
    setChangedElsewhere(false);
  }, []);
  useEffect(() => {
    if (selected === null) { setVersion(null); setRows([]); return; }
    let cancelled = false;
    mdmApi.getVersion(policyId, selected).then((v) => { if (!cancelled) applyVersion(v); }).catch((err) => { if (!cancelled) toast.error(apiErrorMessage(err)); });
    return () => { cancelled = true; };
  }, [policyId, selected, applyVersion]);

  /** The server's copy of the version shown when it differs from the one this screen loaded (content or state),
   *  else null. The server keeps no revision token on a draft (last write wins): the content hash stands for it. */
  const remoteChange = useCallback(async (): Promise<PolicyVersion | null> => {
    const shown = versionRef.current;
    if (!shown) return null;
    const fresh = await mdmApi.getVersion(policyId, shown.version);
    return fresh.contentSha256 !== shown.contentSha256 || fresh.state !== shown.state ? fresh : null;
  }, [policyId]);

  // Live: the policy changed elsewhere (another administrator, an approval executed). The envelope and the list
  // are re-read; the version shown too when it has no unsaved change, else the banner says it changed.
  useEffect(() => registerSocketListener(SocketEvents.POLICY_CHANGED, (p: { policyIds?: number[] }) => {
    if (!Array.isArray(p?.policyIds) || !p.policyIds.map(Number).includes(policyId)) return;
    void (async () => {
      const shownBefore = versionRef.current?.version ?? null;
      await loadPolicy(selectedRef.current, true);
      // loadPolicy moved to another version (this one was discarded): the selection effect loads it.
      if (shownBefore === null || selectedRef.current !== shownBefore) return;
      const fresh = await remoteChange().catch(() => null);
      if (!fresh || versionRef.current?.version !== fresh.version) return;
      if (dirtyRef.current) setChangedElsewhere(true);
      else applyVersion(fresh);
    })();
  }), [policyId, loadPolicy, remoteChange, applyVersion]);

  /** Shows the server's copy of the version, the unsaved changes dropped (after a confirmation). */
  const reloadVersion = async () => {
    const shown = versionRef.current;
    if (!shown) return;
    if (dirtyRef.current && !(await confirm({ message: t('policies.editor.confirmReload') || 'Reload the version saved on the server? Your unsaved changes are lost.', danger: true }))) return;
    try {
      applyVersion(await mdmApi.getVersion(policyId, shown.version));
    } catch (err) {
      toast.error(apiErrorMessage(err));
    }
  };

  const types = useMemo(() => new Map((summary?.types ?? []).map((x) => [x.type, x])), [summary]);
  // The items of the version a reference may name (lot P0-2, tranche T8: references never cross policies).
  const { templates: credentialTemplates } = useCredentialTemplates();
  const refCandidates = useMemo<PayloadRefCandidate[]>(() => rows.map((r) => {
    const v = r.item.values ?? {};
    // A certificate identity (P0-3) is named by its template.
    const tplId = r.item.type === CREDENTIAL_ITEM_TYPE && typeof v.templateId === 'string' ? v.templateId.toLowerCase() : null;
    const tplLabel = tplId ? credentialTemplates.find((x) => x.id.toLowerCase() === tplId)?.label ?? null : null;
    const name = tplLabel ? tplLabel : typeof v.PayloadCertificateFileName === 'string' && v.PayloadCertificateFileName ? v.PayloadCertificateFileName
      : typeof v.PayloadDisplayName === 'string' && v.PayloadDisplayName ? v.PayloadDisplayName : r.item.instance ?? null;
    return { id: r.item.id, type: r.item.type, name, remove: r.item.remove === true };
  }), [rows, credentialTemplates]);
  const titleOfType = useCallback((type: string): string => {
    const x = types.get(type);
    return x ? typeTitle(x) : shortType(type);
  }, [types]);
  /** Deletes an item; when other items of the version reference it, the editor says so first. */
  const deleteRow = async (index: number) => {
    const target = rows[index];
    if (!target) return;
    const id = target.item.id.toLowerCase();
    const referencing = rows.filter((r, i) => i !== index && payloadRefsOf(r.item.values).has(id));
    if (referencing.length > 0) {
      const names = referencing.map((r) => titleOfType(r.item.type)).join(', ');
      if (!(await confirm({
        message: t('policies.editor.confirmDeleteReferenced', { count: referencing.length, names })
          || `This item is referenced by ${referencing.length} other item(s) of the version (${names}). Delete it anyway? Their references will be refused until they are changed.`,
        danger: true,
      }))) return;
    }
    setRows((prev) => prev.filter((r) => r.item.id !== target.item.id));
    setDirty(true);
    setValidated(false);
  };
  const editable = canManage && version?.state === 'draft' && policy?.state !== 'archived' && policy?.shared !== true;

  /** Changes a row; `dirty: false` for a change of display only (the form shown as JSON: the content is the same). */
  const patchRow = (index: number, patch: Partial<Row> | ((r: Row) => Row), dirtyChange = true) => {
    setRows((prev) => prev.map((r, i) => (i === index ? (typeof patch === 'function' ? patch(r) : { ...r, ...patch }) : r)));
    if (!dirtyChange) return;
    setDirty(true);
    setValidated(false);
  };

  /** The content as edited; null (and the rows marked) when a block of JSON does not parse. A row in form mode gives
   *  its item as it is: opened and saved without a change, the content is the same. */
  const buildContent = (): PolicyContentV1 | null => {
    let ok = true;
    const items: AppleItem[] = [];
    const next = rows.map((r) => {
      if (r.item.type === RAW_PROFILE_TYPE || r.item.remove || r.mode === 'form') { items.push(r.item); return r.error ? { ...r, error: null } : r; }
      try {
        const values = parseValues(r.text, t('policies.editor.valuesObject') || 'The values are a JSON object');
        items.push({ ...r.item, values });
        return { ...r, error: null };
      } catch (err) {
        ok = false;
        return { ...r, error: (err as Error).message };
      }
    });
    setRows(next);
    if (!ok) return null;
    const sections: PolicyContentV1['sections'] = { ...(version?.content?.sections ?? {}), apple: { items } };
    if (android) sections.android = android; else delete sections.android;
    if (legacyAgent) sections.legacyAgent = legacyAgent; else delete sections.legacyAgent;
    return { format: 1, sections };
  };

  const save = async (): Promise<boolean> => {
    if (!version) return false;
    const content = buildContent();
    if (!content) { toast.error(t('policies.editor.invalidJson') || 'An item is not valid JSON: fix it before saving.'); return false; }
    setBusy(true);
    try {
      // The draft replaces the whole content: re-read it first, so that another administrator's save is not lost
      // without a word (a failed re-read does not block: the server still refuses a version no longer a draft).
      const fresh = await remoteChange().catch(() => null);
      if (fresh) {
        setChangedElsewhere(true);
        if (fresh.state !== 'draft') {
          toast.error(t('policies.editor.noLongerDraft') || 'This version is no longer a draft (it was submitted or published elsewhere): reload it.', { duration: 7000 });
          return false;
        }
        if (!(await confirm({ message: t('policies.editor.confirmOverwrite') || 'This draft was changed by someone else since you opened it. Save your version anyway? Their changes will be lost.', danger: true }))) return false;
      }
      // The server compares the hash under the lock of the draft (review F070): the one read, or the one just
      // re-read when the operator chose to overwrite it; a save in between answers 409 policyVersionChanged.
      const expected = (fresh ?? version).contentSha256;
      const saved = await mdmApi.saveDraft(policyId, version.version, content, changeNote.trim() || null, expected);
      applyVersion(saved);
      toast.success(t('policies.editor.saved') || 'Draft saved');
      void loadPolicy(saved.version);
      return true;
    } catch (err) {
      if (apiErrorCode(err) === 'policyVersionChanged') {
        // Nothing was written: the edits stay on the screen, the banner offers to reload the saved draft.
        setChangedElsewhere(true);
        toast.error(t('policies.editor.savedElsewhere') || 'This draft was saved elsewhere in the meantime: nothing was saved. Reload it to see the other changes (yours are then lost).', { duration: 9000 });
        return false;
      }
      if (apiErrorCode(err) === 'validationFailed') {
        const details = apiErrorBody(err)?.details;
        setIssues(Array.isArray(details) ? details as PolicyValidationIssue[] : []);
      }
      if (!isStepUpHandled(err)) toast.error(apiErrorMessage(err), { duration: 7000 });
      return false;
    } finally {
      setBusy(false);
    }
  };

  const validate = async () => {
    if (!version) return;
    if (dirty && !(await save())) return;
    setBusy(true);
    try {
      const r = await mdmApi.validateVersion(policyId, version.version);
      setIssues(r.issues);
      setConflicts(r.conflicts);
      setValidated(true);
      if (r.valid) toast.success(t('policies.editor.valid') || 'The content is valid');
    } catch (err) {
      toast.error(apiErrorMessage(err), { duration: 7000 });
    } finally {
      setBusy(false);
    }
  };

  const openPublish = async () => {
    if (dirty) {
      if (!(await save())) return;
    } else {
      // What is submitted is the content stored on the server: it must be the one on the screen.
      const fresh = await remoteChange().catch(() => null);
      if (fresh) {
        applyVersion(fresh);
        toast.error(t('policies.editor.reviewBeforePublish') || 'This version was changed elsewhere: its current content is now shown, review it before publishing.', { duration: 7000 });
        return;
      }
    }
    setPublishOpen(true);
  };

  const newVersion = async (from?: number) => {
    setBusy(true);
    try {
      const v = await mdmApi.newVersion(policyId, from);
      await loadPolicy(v.version);
    } catch (err) {
      if (!isStepUpHandled(err)) toast.error(apiErrorMessage(err), { duration: 7000 });
    } finally {
      setBusy(false);
    }
  };

  const discard = async () => {
    if (!version) return;
    if (!(await confirm({ message: t('policies.editor.confirmDiscard', { version: version.version }) || `Discard version ${version.version}? Its content is lost.`, danger: true }))) return;
    setBusy(true);
    try {
      await mdmApi.discardVersion(policyId, version.version);
      toast.success(t('policies.editor.discarded') || 'Version discarded');
      // The envelope stays (a new draft starts from the published version, or empty).
      await loadPolicy();
    } catch (err) {
      if (!isStepUpHandled(err)) toast.error(apiErrorMessage(err), { duration: 7000 });
    } finally {
      setBusy(false);
    }
  };

  const archive = async () => {
    if (!policy) return;
    if (!(await confirm({ message: t('policies.editor.confirmArchive', { name: policy.name }) || `Archive the policy "${policy.name}"? It can no longer be assigned.`, danger: true }))) return;
    setBusy(true);
    try {
      setPolicy(await mdmApi.archivePolicy(policyId));
      toast.success(t('policies.editor.archived') || 'Policy archived');
    } catch (err) {
      if (!isStepUpHandled(err)) toast.error(apiErrorMessage(err), { duration: 7000 });
    } finally {
      setBusy(false);
    }
  };

  const importProfile = async (file: File) => {
    if (dirty && !(await save())) return;
    setBusy(true);
    try {
      const out = await mdmApi.importRawProfile(policyId, file);
      applyVersion(out.version);
      setImported(out);
      void loadPolicy(out.version.version);
    } catch (err) {
      if (!isStepUpHandled(err)) {
        const reason = (apiErrorBody(err)?.details as { reason?: string } | undefined)?.reason;
        toast.error(reason ? trCode(`mdm.rawProfile.${reason}`, apiErrorMessage(err)) : apiErrorMessage(err), { duration: 8000 });
      }
    } finally {
      setBusy(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  /** Converts an imported profile into typed items (lot P0-2, tranche T9): on the draft as stored, so the changes on
   *  the screen are saved first (asked). The payloads that cannot be converted stay in the imported profile. */
  const convertProfile = async (itemId: string) => {
    if (!version) return;
    let expected: string | undefined = version.contentSha256;
    if (dirty) {
      if (!(await confirm({ message: t('policies.convert.saveFirst') || 'The draft has unsaved changes: save them before converting the profile?' }))) return;
      if (!(await save())) return;
      // The draft was just saved by this screen: the server still checks it is a draft under its lock.
      expected = undefined;
    }
    setBusy(true);
    try {
      const out = await mdmApi.convertRawProfile(policyId, version.version, itemId, expected);
      applyVersion(out.version);
      setConversion(out);
      void loadPolicy(out.version.version);
    } catch (err) {
      if (apiErrorCode(err) === 'policyVersionChanged') {
        setChangedElsewhere(true);
        toast.error(t('policies.editor.savedElsewhere') || 'This draft was saved elsewhere in the meantime: nothing was saved. Reload it to see the other changes (yours are then lost).', { duration: 9000 });
        return;
      }
      if (apiErrorCode(err) === 'validationFailed') {
        const details = apiErrorBody(err)?.details;
        setIssues(Array.isArray(details) ? details as PolicyValidationIssue[] : []);
      }
      if (!isStepUpHandled(err)) toast.error(apiErrorMessage(err), { duration: 7000 });
    } finally {
      setBusy(false);
    }
  };

  if (loading) {
    return <div className="flex h-64 items-center justify-center"><RefreshCw className="w-6 h-6 animate-spin text-text-muted" /></div>;
  }
  if (notFound || !policy) {
    return (
      <PageContainer className="space-y-4 text-center">
        <p className="text-text-muted">{t('policies.notFound') || 'Policy not found'}</p>
        <Link to="/policies" className="text-sm text-accent hover:underline">{t('policies.back') || 'Back to the policies'}</Link>
      </PageContainer>
    );
  }

  const itemIssues = (itemId: string) => issues.filter((i) => i.itemId === itemId);
  const globalIssues = issues.filter((i) => i.itemId !== ANDROID_ITEM && i.itemId !== AGENT_ITEM && (i.itemId === null || !rows.some((r) => r.item.id === i.itemId)));
  const rejected = version?.state === 'rejected';

  return (
    <PageContainer className="space-y-5">
      <Link to="/policies" className="inline-flex items-center gap-1 text-sm text-text-secondary hover:text-text-primary coarse:min-h-10">
        <ArrowLeft size={14} />{t('policies.back') || 'Back to the policies'}
      </Link>

      {/* Envelope */}
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold text-text-primary break-words">{policy.name}</h1>
          <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-text-muted">
            <StateBadge tone={policy.state === 'published' ? 'green' : policy.state === 'draft' ? 'blue' : 'gray'} label={policyStateLabel(t, policy.state)} />
            <span>{categoryLabel(policy.category)}</span>
            {policy.currentVersion && <span>{t('policies.editor.publishedVersion', { version: policy.currentVersion }) || `published: v${policy.currentVersion}`}</span>}
            {policy.shared && <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-violet-400/10 text-violet-400">{t('policies.shared') || 'library'}</span>}
          </p>
          {policy.description && <p className="mt-1 text-sm text-text-secondary whitespace-pre-wrap">{policy.description}</p>}
        </div>
        {canManage && policy.state !== 'archived' && !policy.shared && (
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="secondary" onClick={() => setEnvelopeOpen(true)}><Pencil size={14} className="mr-1.5" />{t('common.edit') || 'Edit'}</Button>
            <Button size="sm" variant="secondary" disabled={busy} onClick={archive}><Archive size={14} className="mr-1.5" />{t('policies.editor.archive') || 'Archive'}</Button>
          </div>
        )}
      </div>

      {/* Versions */}
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-text-muted">{t('policies.editor.versions') || 'Versions'}</span>
        {versions.map((v) => (
          <button key={v.id} type="button"
            onClick={async () => {
              if (v.version === selected) return;
              if (dirty && !(await confirm({ message: t('policies.editor.confirmLeave') || 'The draft has unsaved changes: leave it anyway?', danger: true }))) return;
              setSelected(v.version);
            }}
            className={`flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-full coarse:py-2 ${v.version === selected ? 'bg-accent/15 text-accent' : 'bg-bg-tertiary text-text-muted hover:text-text-primary'}`}>
            v{v.version}
            <span className="opacity-80">{versionStateLabel(t, v.state)}</span>
          </button>
        ))}
        {canManage && policy.state !== 'archived' && !policy.shared && !policy.openVersion && (
          <Button size="sm" variant="secondary" disabled={busy} onClick={() => newVersion()}>
            <Plus className="w-3.5 h-3.5 mr-1" />{t('policies.editor.newVersion') || 'New version'}
          </Button>
        )}
      </div>

      {version && (
        <>
          <div className="flex flex-wrap items-center gap-2 rounded-lg bg-bg-secondary px-3 py-2 text-sm">
            <StateBadge tone={VERSION_TONE[version.state] ?? 'gray'} label={`v${version.version} · ${versionStateLabel(t, version.state)}`} size="md" />
            <span className="text-xs text-text-muted">
              {version.publishedAt ? (t('policies.editor.publishedAt', { at: formatDateTime(version.publishedAt) }) || `published ${formatDateTime(version.publishedAt)}`)
                : version.submittedAt ? (t('policies.editor.submittedAt', { at: formatDateTime(version.submittedAt) }) || `submitted ${formatDateTime(version.submittedAt)}`)
                  : (t('policies.editor.createdAt', { at: formatDateTime(version.createdAt) }) || `created ${formatDateTime(version.createdAt)}`)}
            </span>
            {version.state === 'pending_approval' && (
              <Link to="/admin/security?tab=approvals" className="text-xs text-accent hover:underline">{t('policies.editor.seeApproval') || 'See the approval request'}</Link>
            )}
            {!editable && version.state === 'draft' && !canManage && <span className="text-xs text-text-muted">{t('policies.editor.readOnly') || 'Read only: you cannot edit the policies.'}</span>}
            <span className="ml-auto flex flex-wrap gap-2">
              {editable && (
                <>
                  <input ref={fileRef} type="file" accept=".mobileconfig,application/x-apple-aspen-config,text/xml,application/xml" className="hidden"
                    onChange={(e) => { const f = e.target.files?.[0]; if (f) void importProfile(f); }} />
                  <Button size="sm" variant="secondary" disabled={busy} onClick={() => fileRef.current?.click()}>
                    <FileUp className="w-3.5 h-3.5 mr-1" />{t('policies.editor.importProfile') || 'Import a profile'}
                  </Button>
                  <Button size="sm" variant="secondary" disabled={busy || rows.length >= POLICY_MAX_ITEMS} onClick={() => { setAddFocus(null); setAddOpen(true); }}>
                    <Plus className="w-3.5 h-3.5 mr-1" />{t('policies.editor.addItem') || 'Add an item'}
                  </Button>
                  <Button size="sm" variant="secondary" disabled={busy || !dirty} onClick={() => { void save(); }}>
                    <Save className="w-3.5 h-3.5 mr-1" />{t('common.save') || 'Save'}
                  </Button>
                </>
              )}
              {version.state === 'draft' && (
                <Button size="sm" variant="secondary" disabled={busy} onClick={() => { void validate(); }}>
                  <CheckCircle2 className="w-3.5 h-3.5 mr-1" />{t('policies.editor.validate') || 'Validate'}
                </Button>
              )}
              {editable && (
                <Button size="sm" disabled={busy || (rows.length === 0 && !android && !legacyAgent)} onClick={() => { void openPublish(); }}>
                  <Send className="w-3.5 h-3.5 mr-1" />{t('policies.editor.publish') || 'Publish…'}
                </Button>
              )}
              {canManage && rejected && !policy.openVersion && (
                <Button size="sm" variant="secondary" disabled={busy} onClick={() => newVersion(version.version)}>
                  {t('policies.editor.takeUpAgain') || 'Take it up again as a draft'}
                </Button>
              )}
              {canManage && (version.state === 'draft' || rejected) && !policy.shared && (
                <Button size="sm" variant="secondary" disabled={busy} onClick={discard}><Trash2 className="w-3.5 h-3.5 mr-1" />{t('policies.editor.discard') || 'Discard'}</Button>
              )}
            </span>
          </div>

          {changedElsewhere && (
            <div role="alert" className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-400/30 bg-amber-400/5 px-3 py-2 text-sm text-amber-400">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span className="min-w-0 flex-1">{t('policies.editor.changedElsewhere') || 'This version was changed elsewhere since you opened it. Saving would replace those changes.'}</span>
              <Button size="sm" variant="secondary" disabled={busy} onClick={() => { void reloadVersion(); }}>
                <RefreshCw className="w-3.5 h-3.5 mr-1" />{t('policies.editor.reloadVersion') || 'Reload'}
              </Button>
            </div>
          )}

          {validated && issues.length === 0 && conflicts.length === 0 && (
            <p className="flex items-center gap-1.5 text-sm text-green-400"><CheckCircle2 className="w-4 h-4" />{t('policies.editor.valid') || 'The content is valid'}</p>
          )}
          {globalIssues.length > 0 && (
            <ul className="rounded-lg border border-red-400/30 bg-red-400/5 p-3 text-sm text-red-400 space-y-0.5">
              {globalIssues.map((i, n) => <li key={n} className="flex items-start gap-1.5"><AlertTriangle className="w-4 h-4 mt-0.5 shrink-0" />{issueText(i)}</li>)}
            </ul>
          )}
          <ConflictList conflicts={conflicts} />

          {editable && (
            <label className="block text-sm">
              <span className="text-xs text-text-muted">{t('policies.editor.changeNote') || 'Note of this version (what changes, for the approver and the history)'}</span>
              <input value={changeNote} onChange={(e) => { setChangeNote(e.target.value); setDirty(true); }} maxLength={2000}
                className="mt-1 w-full rounded border border-border bg-bg-secondary px-2 py-1.5 text-sm text-text-primary" />
            </label>
          )}
          {!editable && version.changeNote && <p className="text-sm text-text-secondary">{version.changeNote}</p>}

          {/* Items of the Apple section (hidden for a version that has only Android settings) */}
          {(rows.length > 0 || (!android && !legacyAgent)) && <section className="space-y-3">
            <h2 className="text-sm font-semibold text-text-primary">
              {t('policies.editor.items', { count: rows.length }) || `${rows.length} item(s)`}
            </h2>
            {rows.length === 0 && <p className="text-sm text-text-muted">{t('policies.editor.noItem') || 'This version has no item yet.'}</p>}
            {rows.map((r, index) => (
              <ItemEditor
                key={r.item.id}
                row={r}
                summary={types.get(r.item.type)}
                editable={!!editable}
                issues={itemIssues(r.item.id)}
                onChange={(patch, dirtyChange) => patchRow(index, patch, dirtyChange)}
                onDelete={() => { void deleteRow(index); }}
                onAddType={rows.length < POLICY_MAX_ITEMS ? (type) => { setAddFocus(type); setAddOpen(true); } : undefined}
                refs={{ candidates: refCandidates, selfId: r.item.id, typeTitle: titleOfType }}
                onConvert={editable && r.item.type === RAW_PROFILE_TYPE ? () => { void convertProfile(r.item.id); } : undefined}
                busy={busy}
              />
            ))}
          </section>}
        </>
      )}

      {version && (android || editable) && (
        <AndroidPolicySection
          section={android}
          editable={!!editable}
          issues={issues.filter((i) => i.itemId === ANDROID_ITEM)}
          onChange={(next) => { setAndroid(next); setDirty(true); setValidated(false); }}
        />
      )}

      {version && (legacyAgent || editable) && (
        <LegacyAgentPolicySection
          key={version.id}
          section={legacyAgent}
          editable={!!editable}
          issues={issues.filter((i) => i.itemId === AGENT_ITEM)}
          onChange={(next) => { setLegacyAgent(next); setDirty(true); setValidated(false); }}
        />
      )}

      {/* Assignments */}
      <section className="pt-2">
        <AssignmentsPanel
          resource={{ id: policy.id, tenantId: policy.tenantId, name: policy.name, published: policy.currentVersion !== null && policy.state === 'published' }}
          canManage={canManage && policy.state !== 'archived'}
          onChanged={() => { void loadPolicy(selected); }}
        />
      </section>

      <AppleTypePicker
        open={addOpen}
        onClose={() => { setAddOpen(false); setAddFocus(null); }}
        focusType={addFocus}
        types={summary?.types ?? null}
        onAdd={(type, values) => {
          setRows((prev) => [...prev, rowOf({ id: newId(), type, values: values ? structuredClone(values) : {} })]);
          setDirty(true);
          setValidated(false);
        }}
      />
      <EnvelopeDialog open={envelopeOpen} onClose={() => setEnvelopeOpen(false)} policy={policy} onSaved={setPolicy} />
      <ImpactConfirmDialog
        open={publishOpen}
        onClose={() => setPublishOpen(false)}
        title={t('policies.editor.publishTitle', { name: policy.name, version: version?.version ?? '' }) || `Publish "${policy.name}" v${version?.version ?? ''}`}
        intro={t('policies.editor.publishIntro') || 'A published version is immutable: it replaces the previous one on every device the policy is assigned to.'}
        confirmLabel={t('policies.editor.publishNow') || 'Publish'}
        load={() => mdmApi.versionImpact(policyId, version!.version)}
        apply={async () => {
          try {
            const outcome = await mdmApi.submitVersion(policyId, version!.version, version!.contentSha256);
            announceSubmitOutcome(t, outcome);
            await loadPolicy(version!.version);
            // The version shown changed state (published, or awaiting approval): read it again.
            mdmApi.getVersion(policyId, version!.version).then(applyVersion).catch(() => { /* list reloaded above */ });
          } catch (err) {
            if (apiErrorCode(err) === 'policyVersionChanged') {
              // Saved elsewhere since the preview: nothing published. The server's copy is shown to be reviewed.
              setPublishOpen(false);
              const fresh = await remoteChange().catch(() => null);
              if (fresh && !dirtyRef.current) applyVersion(fresh);
              else setChangedElsewhere(true);
              toast.error(t('policies.editor.reviewBeforePublish') || 'This version was changed elsewhere: its current content is now shown, review it before publishing.', { duration: 8000 });
              throw err;
            }
            if (apiErrorCode(err) === 'validationFailed') {
              const details = apiErrorBody(err)?.details;
              setIssues(Array.isArray(details) ? details as PolicyValidationIssue[] : []);
            }
            if (!isStepUpHandled(err)) toast.error(apiErrorMessage(err), { duration: 8000 });
            throw err;
          }
        }}
      />
      <Modal
        open={imported !== null}
        onClose={() => setImported(null)}
        size="md"
        title={t('policies.editor.importedTitle') || 'Profile imported'}
        footer={<Button onClick={() => setImported(null)}>{t('common.close') || 'Close'}</Button>}
      >
        {imported && (
          <div className="space-y-2 text-sm">
            <p className="text-text-secondary">{t('policies.editor.importedPayloads') || 'Payloads'}: <span className="text-text-primary">{imported.payloadTypes.map(shortType).join(', ') || '—'}</span></p>
            {imported.movedSecrets.length > 0 && (
              <p className="text-text-secondary">
                {t('policies.editor.importedSecrets', { count: imported.movedSecrets.length }) || `${imported.movedSecrets.length} secret(s) moved to the vault`}:
                <span className="ml-1 font-mono text-text-primary">{imported.movedSecrets.join(', ')}</span>
              </p>
            )}
            {(imported.suspectKeys?.length ?? 0) > 0 && (
              <div className="rounded border border-amber-400/40 bg-amber-400/5 p-2 text-xs text-amber-400">
                <p>{t('policies.editor.importedSuspect', { count: imported.suspectKeys!.length }) || `${imported.suspectKeys!.length} key(s) look like secrets but were kept in clear in the policy (they are still delivered encrypted to each device). Check them before publishing; delete the item to remove them.`}</p>
                <p className="mt-1 font-mono text-text-primary break-all">{imported.suspectKeys!.join(', ')}</p>
              </div>
            )}
            {imported.signed && imported.signature?.signer && (
              <p className="text-xs text-text-secondary">
                {(imported.signature.trusted
                  ? t('policies.editor.importedSignedTrusted', { signer: imported.signature.signer.subject })
                  : t('policies.editor.importedSignedUntrusted', { signer: imported.signature.signer.subject }))
                  || `The file was signed by ${imported.signature.signer.subject}: the signature verifies${imported.signature.trusted ? ' and its certificate chains to a public root' : ', but its certificate does not chain to a public root'}. The signature was removed: the profile is delivered by this server, encrypted for each device.`}
              </p>
            )}
            {imported.signature?.status === 'unsupported' && (
              <p className="text-xs text-amber-400">{t('policies.editor.importedSignedUnverified') || 'The file was signed with an algorithm this server does not verify: the signature was removed without being checked. The profile is delivered by this server, encrypted for each device.'}</p>
            )}
            <p className="text-xs text-text-muted">{t('policies.editor.importedHint') || 'Check the payloads before publishing: a raw profile is delivered as it is.'}</p>
          </div>
        )}
      </Modal>
      <Modal
        open={conversion !== null}
        onClose={() => setConversion(null)}
        size="md"
        title={t('policies.convert.title') || 'Profile converted'}
        footer={<Button onClick={() => setConversion(null)}>{t('common.close') || 'Close'}</Button>}
      >
        {conversion && (
          <div className="space-y-3 text-sm">
            <section className="space-y-1">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-text-muted">
                {t('policies.convert.converted', { count: conversion.converted.length }) || `Converted into items (${conversion.converted.length})`}
              </h3>
              {conversion.converted.length === 0
                ? <p className="text-text-muted">{t('policies.convert.noneConverted') || 'No payload could be converted: the profile stays as it was.'}</p>
                : (
                  <ul className="divide-y divide-border/40">
                    {conversion.converted.map((c) => (
                      <li key={c.itemId} className="flex items-center gap-2 rounded px-1 py-1.5 hover:bg-bg-tertiary">
                        <CheckCircle2 className="h-4 w-4 shrink-0 text-green-400" />
                        <span className="text-text-primary">{titleOfType(c.type)}</span>
                        <span className="ml-auto font-mono text-[11px] text-text-muted">{shortType(c.type)}</span>
                      </li>
                    ))}
                  </ul>
                )}
            </section>
            {conversion.kept.length > 0 && (
              <section className="space-y-1">
                <h3 className="text-xs font-semibold uppercase tracking-wide text-text-muted">
                  {t('policies.convert.kept', { count: conversion.kept.length }) || `Kept in the imported profile (${conversion.kept.length})`}
                </h3>
                <ul className="divide-y divide-border/40">
                  {conversion.kept.map((k) => (
                    <li key={k.index} className="flex flex-wrap items-center gap-2 rounded px-1 py-1.5 hover:bg-bg-tertiary">
                      <span className="font-mono text-[11px] text-text-primary">{k.type ? shortType(k.type) : '—'}</span>
                      <span className="rounded-full bg-amber-400/10 px-2 py-0.5 text-[11px] text-amber-400">{convertReasonText(k.reason)}</span>
                    </li>
                  ))}
                </ul>
              </section>
            )}
            <p className="text-xs text-text-muted">{t('policies.convert.secretsHint') || 'The secrets of the converted payloads were moved to their keys in the vault; none is shown here. Review the items before publishing.'}</p>
          </div>
        )}
      </Modal>
    </PageContainer>
  );
}

/** A key of the type, in the list of its keys; `credential`: the note of a key that takes a certificate identity (P0-3). */
function keyLine(k: SchemaKey, secret: boolean, credential?: string): string {
  return `${k.name}: ${k.type}${k.required ? ' *' : ''}${secret ? ' (secret)' : ''}${credential ? ` (${credential})` : ''}`;
}

/** The form of a type: the one already received, else asked for (once per type for the session); `failed` when it
 *  cannot be read (the item is then edited as JSON). */
function useTypeForm(type: string, skip: boolean): { detail: AppleFormTypeDetail | undefined; failed: boolean } {
  const [detail, setDetail] = useState<AppleFormTypeDetail | undefined>(() => (skip ? undefined : mdmApi.schemaFormLoaded(type)));
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (skip) { setDetail(undefined); return; }
    const known = mdmApi.schemaFormLoaded(type);
    if (known) { setDetail(known); setFailed(false); return; }
    let alive = true;
    setFailed(false);
    mdmApi.schemaForm(type).then((d) => { if (alive) setDetail(d); }).catch(() => { if (alive) setFailed(true); });
    return () => { alive = false; };
  }, [type, skip]);
  return { detail, failed };
}

function ItemEditor({ row, summary, editable, issues, onChange, onDelete, onAddType, refs, onConvert, busy }: {
  row: Row;
  /** The type in the summary of the catalog (undefined: not in the catalog, or the raw profile). */
  summary: AppleFormTypeSummary | undefined;
  editable: boolean;
  issues: PolicyValidationIssue[];
  onChange: (patch: Partial<Row> | ((r: Row) => Row), dirtyChange?: boolean) => void;
  onDelete: () => void;
  /** Opens the picker of the types on a type (a declaration superseding a key of the restrictions). */
  onAddType?: (type: string) => void;
  /** The items of the version the references of the item may name. */
  refs?: RefContext;
  /** An imported profile of an editable draft: converts its payloads into typed items. */
  onConvert?: () => void;
  busy?: boolean;
}) {
  const { t } = useTranslation();
  const [keysOpen, setKeysOpen] = useState(false);
  const { item } = row;
  const raw = item.type === RAW_PROFILE_TYPE;
  const { detail, failed } = useTypeForm(item.type, raw);
  const descriptor = detail?.descriptor;
  const needsInstance = !raw && descriptor?.merge === 'collection' && !descriptor.instanceKey;
  const canRemove = !raw && descriptor?.merge !== undefined && descriptor.merge !== 'keyed';
  const setItem = (patch: Partial<AppleItem>) => onChange((r) => ({ ...r, item: { ...r.item, ...patch } }));
  const field = 'rounded border border-border bg-bg-secondary px-2 py-1.5 text-sm text-text-primary';
  const title = raw ? (t('policies.form.rawProfileTitle') || 'Imported profile') : summary ? typeTitle(summary) : shortType(item.type);
  // The form when the type's is there and the row is in form mode; JSON otherwise (by choice, or as a way out).
  const formShown = !!detail && row.mode === 'form';
  const valuesObject = t('policies.editor.valuesObject') || 'The values are a JSON object';

  const toJson = () => onChange((r) => ({ ...r, mode: 'json', text: pretty(r.item.values ?? {}), error: null }), false);
  const toForm = () => {
    let values: Record<string, JsonValue>;
    try {
      values = parseValues(row.text, valuesObject);
    } catch (err) {
      onChange({ error: (err as Error).message }, false);
      return;
    }
    const changed = JSON.stringify(values) !== JSON.stringify(item.values ?? {});
    onChange((r) => ({ ...r, mode: 'form', error: null, item: changed ? { ...r.item, values } : r.item }), changed);
  };

  return (
    <div className={`rounded-lg bg-bg-secondary p-3 space-y-2 ${issues.length || row.error ? 'ring-1 ring-red-400/50' : ''}`} data-item-type={item.type}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-text-primary">{title}</span>
        <span className="font-mono text-[11px] text-text-muted break-all">{item.type}</span>
        {summary && !summary.enabled && <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-amber-400/10 text-amber-400">{t('policies.editor.typeDisabled') || 'not offered'}</span>}
        {item.remove && <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-red-400/10 text-red-400">{t('policies.editor.tombstone') || 'removes the inherited one'}</span>}
        <span className="ml-auto flex items-center gap-2">
          {!raw && !item.remove && detail && (
            <SegmentedTabs size="sm" fill={false} value={row.mode} ariaLabel={t('policies.form.modeLabel') || 'Edit as'}
              onChange={(m) => { if (m !== row.mode) { if (m === 'json') toJson(); else toForm(); } }}
              tabs={[{ id: 'form', label: t('policies.form.modeForm') || 'Form' }, { id: 'json', label: t('policies.form.modeJson') || 'JSON' }]} />
          )}
          {editable && (
            <button type="button" onClick={onDelete} aria-label={t('common.delete') || 'Delete'} title={t('common.delete') || 'Delete'}
              className="p-1 rounded text-text-muted hover:text-red-400 coarse:min-h-10 coarse:min-w-10">
              <Trash2 className="w-4 h-4" />
            </button>
          )}
        </span>
      </div>

      {(needsInstance || item.instance !== undefined) && (
        <label className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-xs text-text-muted">{t('policies.editor.instance') || 'Instance'}</span>
          <input value={item.instance ?? ''} disabled={!editable} onChange={(e) => setItem({ instance: e.target.value || undefined })} maxLength={64} className={`${field} w-64 max-w-full`} />
        </label>
      )}
      {canRemove && (editable || item.remove) && (
        <ToggleSwitch size="sm" checked={item.remove === true} disabled={!editable}
          label={t('policies.editor.removeInherited') || 'Remove the inherited instance instead of setting values'}
          onChange={(on) => onChange((r) => {
            const next = { ...r.item };
            if (on) { next.remove = true; delete next.values; } else { delete next.remove; next.values = {}; }
            return { ...r, item: next, text: pretty(next.values ?? {}), error: null };
          })} />
      )}

      {raw ? (
        <div className="space-y-2">
          <p className="text-xs text-text-muted">{t('policies.editor.rawProfile') || 'Imported profile: delivered as it is, encrypted for each device. Its content is not edited here (delete the item and import the file again to replace it).'}</p>
          {Array.isArray(item.values?.payloads) && item.values!.payloads.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {(item.values!.payloads as Array<Record<string, JsonValue>>).map((p, n) => (
                <span key={n} className="rounded-full bg-bg-tertiary px-2 py-0.5 font-mono text-[11px] text-text-secondary">
                  {typeof p?.PayloadType === 'string' && p.PayloadType ? shortType(p.PayloadType) : '—'}
                </span>
              ))}
            </div>
          )}
          {onConvert && (
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="secondary" disabled={busy} onClick={onConvert}>
                <ListTree className="mr-1 h-4 w-4" />{t('policies.convert.button') || 'Convert to items'}
              </Button>
              <span className="text-xs text-text-muted">{t('policies.convert.hint') || 'The payloads of an offered type become items edited by forms; the others stay in the imported profile.'}</span>
            </div>
          )}
        </div>
      ) : item.remove ? null : formShown ? (
        <AppleItemForm type={item.type} detail={detail} values={item.values ?? {}} editable={editable} issues={issues}
          onAddType={onAddType} refs={refs} onChange={(values) => onChange((r) => ({ ...r, item: { ...r.item, values } }))} />
      ) : !detail && !failed && row.mode === 'form' ? (
        <p className="flex items-center gap-1.5 text-xs text-text-muted"><RefreshCw className="w-3.5 h-3.5 animate-spin" />{t('policies.form.loadingForm') || 'Loading the form…'}</p>
      ) : (
        <>
          {failed && <p className="text-xs text-amber-400">{t('policies.form.formUnavailable') || 'The form of this type cannot be read: the item is edited as JSON.'}</p>}
          <textarea
            value={row.mode === 'json' ? row.text : pretty(item.values ?? {})}
            readOnly={!editable}
            aria-label={t('policies.form.jsonLabel', { type: title }) || `Values of ${title} (JSON)`}
            onChange={(e) => onChange({ mode: 'json', text: e.target.value, error: null })}
            rows={Math.min(18, Math.max(4, (row.mode === 'json' ? row.text : pretty(item.values ?? {})).split('\n').length))}
            spellCheck={false}
            autoCapitalize="off"
            className="w-full rounded border border-border bg-bg-primary px-2 py-1.5 font-mono text-xs text-text-primary"
          />
          {row.error && <p role="alert" className="text-xs text-red-400">{row.error}</p>}
          {detail && detail.entry.keys.length > 0 && (
            <div className="text-xs">
              <button type="button" onClick={() => setKeysOpen(!keysOpen)} className="text-accent hover:underline coarse:min-h-9" aria-expanded={keysOpen}>
                {keysOpen ? (t('policies.editor.hideKeys') || 'Hide the keys of this type') : (t('policies.editor.showKeys', { count: detail.entry.keys.length }) || `Keys of this type (${detail.entry.keys.length})`)}
              </button>
              {keysOpen && (
                <>
                  <ul className="mt-1 grid gap-x-4 gap-y-0.5 font-mono text-[11px] text-text-secondary sm:grid-cols-2">
                    {detail.entry.keys.map((k) => <li key={k.name} title={k.title}>{keyLine(k, k.name in detail.secretKeys,
                      detail.payloadRefs[k.name]?.accepts.includes(CREDENTIAL_ITEM_TYPE) ? (t('pki.editor.keyLineCredential') || 'dynamic certificate') : undefined)}</li>)}
                  </ul>
                  <p className="mt-1 text-[11px] text-text-muted">
                    {t('policies.editor.keysHint', { secret: '{"$secretValue": "…"}', variables: '{{device.name}}, {{user.email}}' })}
                  </p>
                </>
              )}
            </div>
          )}
        </>
      )}

      {editable ? (
        <input value={item.note ?? ''} onChange={(e) => setItem({ note: e.target.value || undefined })} maxLength={500}
          placeholder={t('policies.editor.note') || 'Comment (never sent to a device)'} aria-label={t('policies.editor.note') || 'Comment (never sent to a device)'}
          className={`${field} w-full text-xs`} />
      ) : item.note ? <p className="text-xs text-text-muted">{item.note}</p> : null}

      {issues.length > 0 && (
        <ul className="text-xs text-red-400 space-y-0.5">
          {issues.map((i, n) => <li key={n} className="flex items-start gap-1.5"><AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" />{issueText(i)}</li>)}
        </ul>
      )}
    </div>
  );
}

function EnvelopeDialog({ open, onClose, policy, onSaved }: { open: boolean; onClose: () => void; policy: Policy; onSaved: (p: Policy) => void }) {
  const { t } = useTranslation();
  const [name, setName] = useState(policy.name);
  const [description, setDescription] = useState(policy.description ?? '');
  const [category, setCategory] = useState(policy.category);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (open) { setName(policy.name); setDescription(policy.description ?? ''); setCategory(policy.category); } }, [open, policy]);
  const categories = POLICY_CATEGORIES.includes(policy.category as typeof POLICY_CATEGORIES[number]) ? [...POLICY_CATEGORIES] : [...POLICY_CATEGORIES, policy.category];
  const save = async () => {
    setBusy(true);
    try {
      onSaved(await mdmApi.updatePolicy(policy.id, { name: name.trim(), description: description.trim() || null, category }));
      toast.success(t('common.saved') || 'Saved');
      onClose();
    } catch (err) {
      if (!isStepUpHandled(err)) toast.error(apiErrorMessage(err), { duration: 7000 });
    } finally {
      setBusy(false);
    }
  };
  const field = 'mt-1 w-full rounded border border-border bg-bg-secondary px-2 py-1.5 text-sm text-text-primary';
  return (
    <Modal
      open={open}
      onClose={() => { if (!busy) onClose(); }}
      size="md"
      title={t('policies.editor.envelopeTitle') || 'Edit the policy'}
      footer={(
        <>
          <Button variant="secondary" onClick={onClose} disabled={busy}>{t('common.cancel') || 'Cancel'}</Button>
          <Button onClick={save} loading={busy} disabled={!name.trim() || !POLICY_CATEGORY_RE.test(category)}>{t('common.save') || 'Save'}</Button>
        </>
      )}
    >
      <div className="space-y-3 text-sm">
        <label className="block">
          <span className="text-xs text-text-muted">{t('policies.name') || 'Name'}</span>
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={200} className={field} />
        </label>
        <label className="block">
          <span className="text-xs text-text-muted">{t('common.description') || 'Description'}</span>
          <textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={3} maxLength={10000} className={field} />
        </label>
        <label className="block">
          <span className="text-xs text-text-muted">{t('policies.categoryLabel') || 'Category'}</span>
          <select value={category} onChange={(e) => setCategory(e.target.value)} className={field}>
            {categories.map((c) => <option key={c} value={c}>{categoryLabel(c)}</option>)}
          </select>
        </label>
      </div>
    </Modal>
  );
}
