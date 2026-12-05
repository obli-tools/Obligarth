import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { Ban, CheckCircle2, CheckSquare, Download, RefreshCw, RotateCw, Square } from 'lucide-react';
import {
  CREDENTIAL_ISSUANCE_STATES, CREDENTIAL_REVOKE_REASONS,
  type CredentialIssuanceState, type CredentialIssuanceView, type CredentialRevokeReason, type CredentialTemplateView,
} from '@obligarth/shared';
import { pkiApi } from '@/api/pki.api';
import { Button } from '@/components/common/Button';
import { Input } from '@/components/common/Input';
import { Modal } from '@/components/common/Modal';
import { GuardedActionDialog } from '@/components/guard/GuardedActionDialog';
import { ChoicePill, Pill, expiryTone } from '@/components/mdm/apps/appsUi';
import { SortTh, nextSort, type SortState } from '@/components/mdm/updates/updatesUi';
import { saveBlob } from '@/utils/download';
import { IssuanceStatePill, formatDay, issuanceStateLabel, pkiCodeText, pkiErrorToast, usePkiManage } from './pkiUi';

// The Issued certificates tab of the Certificates page (P0-3 §6): the certificates of the devices, a page at a time
// (cursor), filtered by template, state and device, sorted, live (pki.issuance_changed). Renew asks a new generation at
// once; Revoke goes through the guarded action mdm.revoke_credentials (levels, typed confirmation, never the whole
// fleet); the certificates of an outside CA to revoke by hand are exported as CSV and confirmed one by one.

type SortKey = 'device' | 'template' | 'state' | 'notAfter' | 'created';
const PAGE = 100;
const RENEWABLE: ReadonlySet<CredentialIssuanceState> = new Set(['issued', 'failed', 'expired']);
const REVOCABLE: ReadonlySet<CredentialIssuanceState> = new Set(['preparing', 'ready', 'delivering', 'issued']);
const STATE_ORDER = CREDENTIAL_ISSUANCE_STATES as readonly string[];

export function IssuancesTab() {
  const { t } = useTranslation();
  const canManage = usePkiManage();
  const [items, setItems] = useState<CredentialIssuanceView[] | null>(null);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [templates, setTemplates] = useState<CredentialTemplateView[]>([]);
  const [templateId, setTemplateId] = useState<string | undefined>();
  const [state, setState] = useState<CredentialIssuanceState | undefined>();
  const [deviceText, setDeviceText] = useState('');
  const [sort, setSort] = useState<SortState<SortKey>>({ key: 'created', dir: 'desc' });
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [revoking, setRevoking] = useState<CredentialIssuanceView[] | null>(null);
  const [reason, setReason] = useState<CredentialRevokeReason | null>(null);
  const deviceId = /^\d+$/.test(deviceText.trim()) ? Number(deviceText.trim()) : undefined;

  const load = useCallback(async (more?: string | null) => {
    setLoading(true);
    try {
      const page = await pkiApi.issuances({ templateId, state, deviceId, cursor: more ?? undefined, limit: PAGE });
      setItems((cur) => (more ? [...(cur ?? []), ...page.items] : page.items));
      setCursor(page.nextCursor);
      if (!more) setSelected(new Set());
    } catch (err) { pkiErrorToast(err); } finally { setLoading(false); }
  }, [templateId, state, deviceId]);
  useEffect(() => { void load(); }, [load]);
  useEffect(() => { pkiApi.templates().then(setTemplates).catch(() => setTemplates([])); }, []);

  // Live: a burst of changes reloads once.
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    const off = pkiApi.onIssuanceChanged(() => {
      if (timer.current) clearTimeout(timer.current);
      timer.current = setTimeout(() => { void load(); }, 800);
    });
    return () => { off(); if (timer.current) clearTimeout(timer.current); };
  }, [load]);

  const rows = useMemo(() => (items ?? []).slice().sort((a, b) => {
    let d = 0;
    if (sort.key === 'device') d = (a.deviceName ?? String(a.deviceId)).localeCompare(b.deviceName ?? String(b.deviceId));
    else if (sort.key === 'template') d = (a.templateLabel ?? '').localeCompare(b.templateLabel ?? '');
    else if (sort.key === 'state') d = STATE_ORDER.indexOf(a.state) - STATE_ORDER.indexOf(b.state);
    else if (sort.key === 'notAfter') d = Date.parse(a.notAfter ?? '9999-12-31') - Date.parse(b.notAfter ?? '9999-12-31');
    else d = Date.parse(a.createdAt) - Date.parse(b.createdAt);
    return sort.dir === 'asc' ? d : -d;
  }), [items, sort]);
  const onSort = (k: SortKey) => setSort(nextSort(sort, k));

  const toggle = (id: string) => setSelected((cur) => { const n = new Set(cur); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const renew = async (x: CredentialIssuanceView) => {
    try {
      await pkiApi.renew(x.id);
      toast.success(t('pki.issuances.renewQueued') || 'A new certificate is being prepared for this device.');
      await load();
    } catch (err) { pkiErrorToast(err); }
  };
  const confirmRevoked = async (x: CredentialIssuanceView) => {
    try {
      await pkiApi.confirmRevoked(x.id);
      toast.success(t('pki.issuances.confirmedRevoked') || 'Recorded as revoked.');
      await load();
    } catch (err) { pkiErrorToast(err); }
  };
  const exportCsv = async () => {
    try {
      const d = await pkiApi.manualRevocationsCsv({ templateId, deviceId });
      await saveBlob(d.blob, d.filename);
    } catch (err) { pkiErrorToast(err); }
  };
  const startRevoke = (list: CredentialIssuanceView[]) => { setReason(null); setRevoking(list.filter((x) => REVOCABLE.has(x.state))); };
  const chosen = (items ?? []).filter((x) => selected.has(x.id) && REVOCABLE.has(x.state));

  return (
    <div className="space-y-3" data-testid="pki-issuances">
      <div className="space-y-2 rounded-xl bg-bg-secondary p-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-text-muted mr-1">{t('pki.issuances.template') || 'Template'}</span>
          <ChoicePill active={!templateId} onClick={() => setTemplateId(undefined)}>{t('pki.issuances.all') || 'All'}</ChoicePill>
          {templates.map((x) => <ChoicePill key={x.id} active={templateId === x.id} onClick={() => setTemplateId(x.id)}>{x.label}</ChoicePill>)}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-text-muted mr-1">{t('pki.issuances.state') || 'State'}</span>
          <ChoicePill active={!state} onClick={() => setState(undefined)}>{t('pki.issuances.all') || 'All'}</ChoicePill>
          {CREDENTIAL_ISSUANCE_STATES.map((s) => <ChoicePill key={s} active={state === s} onClick={() => setState(s)}>{issuanceStateLabel(s)}</ChoicePill>)}
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <div className="w-40">
            <Input value={deviceText} onChange={(e) => setDeviceText(e.target.value)} inputMode="numeric" aria-label={t('pki.issuances.deviceId') || 'Device id'}
              placeholder={t('pki.issuances.deviceId') || 'Device id'} />
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            {canManage && chosen.length > 0 && (
              <Button size="sm" variant="danger" onClick={() => startRevoke(chosen)} data-testid="pki-revoke-selected">
                <Ban size={14} className="mr-1" />{t('pki.issuances.revokeSelected', { count: chosen.length }) || `Revoke (${chosen.length})`}
              </Button>
            )}
            <Button size="sm" variant="secondary" onClick={() => void exportCsv()} data-testid="pki-export-manual">
              <Download size={14} className="mr-1" />{t('pki.issuances.exportManual') || 'Manual revocations (CSV)'}
            </Button>
            <button type="button" onClick={() => void load()} aria-label={t('common.refresh') || 'Refresh'}
              className="p-2 rounded-lg text-text-muted hover:text-text-primary hover:bg-bg-tertiary coarse:min-h-10 coarse:min-w-10">
              <RefreshCw size={16} className={loading ? 'animate-spin' : ''} />
            </button>
          </div>
        </div>
      </div>
      <div className="overflow-x-auto rounded-xl bg-bg-secondary">
        <table className="w-full text-sm">
          <thead className="text-xs text-text-muted">
            <tr className="text-left">
              <th className="w-8 px-3 py-2" />
              <SortTh sort={sort} k="device" onSort={onSort}>{t('pki.issuances.device') || 'Device'}</SortTh>
              <SortTh sort={sort} k="template" onSort={onSort}>{t('pki.issuances.template') || 'Template'}</SortTh>
              <SortTh sort={sort} k="state" onSort={onSort}>{t('pki.issuances.state') || 'State'}</SortTh>
              <th className="font-medium px-3 py-2">{t('pki.issuances.subject') || 'Subject'}</th>
              <SortTh sort={sort} k="notAfter" onSort={onSort}>{t('pki.issuances.notAfter') || 'Expires'}</SortTh>
              <SortTh sort={sort} k="created" onSort={onSort}>{t('pki.issuances.created') || 'Requested'}</SortTh>
              <th className="px-4 py-2" />
            </tr>
          </thead>
          <tbody>
            {items && rows.length === 0 && (
              <tr><td colSpan={8} className="px-4 py-6 text-center text-text-muted">{t('pki.issuances.empty') || 'No certificate issued yet.'}</td></tr>
            )}
            {rows.map((x) => {
              const sel = selected.has(x.id);
              return (
                <tr key={x.id} className="border-t border-border/50 hover:bg-bg-tertiary" data-testid="pki-issuance-row" data-state={x.state}>
                  <td className="px-3 py-2.5">
                    {canManage && REVOCABLE.has(x.state) && (
                      <button type="button" aria-pressed={sel} onClick={() => toggle(x.id)} aria-label={t('pki.issuances.select') || 'Select'}
                        className="text-text-muted hover:text-text-primary">{sel ? <CheckSquare size={15} className="text-accent" /> : <Square size={15} />}</button>
                    )}
                  </td>
                  <td className="px-3 py-2.5">
                    <Link to={`/devices/${x.deviceId}`} className="font-medium text-text-primary hover:underline">{x.deviceName || `#${x.deviceId}`}</Link>
                  </td>
                  <td className="px-3 py-2.5 text-text-secondary">
                    {x.templateLabel ?? '—'}
                    {x.generation > 1 && <span className="ml-1 text-xs text-text-muted">{t('pki.issuances.generation', { n: x.generation }) || `gen. ${x.generation}`}</span>}
                  </td>
                  <td className="px-3 py-2.5">
                    <span className="inline-flex flex-wrap items-center gap-1">
                      <IssuanceStatePill state={x.state} />
                      {x.failureCode && <span className="text-xs text-red-400" title={x.failureCode}>{pkiCodeText(x.failureCode) ?? x.failureCode}</span>}
                    </span>
                  </td>
                  <td className="px-3 py-2.5 font-mono text-xs text-text-secondary break-all">{x.subject ?? '—'}</td>
                  <td className="px-3 py-2.5 text-xs whitespace-nowrap">
                    {x.notAfter ? <Pill tone={x.state === 'issued' ? expiryTone(x.notAfter) : 'gray'}>{formatDay(x.notAfter)}</Pill> : '—'}
                  </td>
                  <td className="px-3 py-2.5 text-xs text-text-muted whitespace-nowrap">{formatDay(x.createdAt)}</td>
                  <td className="px-4 py-2.5 text-right whitespace-nowrap">
                    {canManage && RENEWABLE.has(x.state) && (
                      <button type="button" onClick={() => void renew(x)} title={t('pki.issuances.renew') || 'Renew'} aria-label={t('pki.issuances.renew') || 'Renew'}
                        className="p-1.5 rounded text-text-muted hover:text-text-primary hover:bg-bg-hover" data-testid="pki-renew"><RotateCw size={14} /></button>
                    )}
                    {canManage && REVOCABLE.has(x.state) && (
                      <button type="button" onClick={() => startRevoke([x])} title={t('pki.issuances.revoke') || 'Revoke'} aria-label={t('pki.issuances.revoke') || 'Revoke'}
                        className="p-1.5 rounded text-text-muted hover:text-red-400 hover:bg-bg-hover" data-testid="pki-revoke"><Ban size={14} /></button>
                    )}
                    {canManage && x.state === 'revocation_manual' && (
                      <button type="button" onClick={() => void confirmRevoked(x)} title={t('pki.issuances.confirmRevoked') || 'Revoked at the CA'}
                        aria-label={t('pki.issuances.confirmRevoked') || 'Revoked at the CA'}
                        className="p-1.5 rounded text-text-muted hover:text-green-400 hover:bg-bg-hover"><CheckCircle2 size={14} /></button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {cursor && (
        <div className="flex justify-center">
          <Button size="sm" variant="secondary" loading={loading} onClick={() => void load(cursor)}>{t('pki.issuances.more') || 'Load more'}</Button>
        </div>
      )}
      {revoking && revoking.length > 0 && reason === null && (
        <Modal open onClose={() => setRevoking(null)} size="sm" title={t('pki.issuances.revokeTitle') || 'Revoke device certificates'}>
          <div className="space-y-3">
            <p className="text-sm text-text-muted">{t('pki.issuances.reasonPrompt', { count: revoking.length }) || `Why are these ${revoking.length} certificate(s) revoked?`}</p>
            <div className="flex flex-wrap gap-1.5">
              {CREDENTIAL_REVOKE_REASONS.map((r) => (
                <ChoicePill key={r} active={false} onClick={() => setReason(r)}>{t(`pki.issuances.reasons.${r}`) || r}</ChoicePill>
              ))}
            </div>
          </div>
        </Modal>
      )}
      {revoking && revoking.length > 0 && reason !== null && (
        <GuardedActionDialog open onClose={() => { setRevoking(null); setReason(null); }} actionKey="mdm.revoke_credentials"
          title={t('pki.issuances.revokeTitle') || 'Revoke device certificates'}
          selection={{ deviceIds: [...new Set(revoking.map((x) => x.deviceId))] }}
          params={{ issuanceIds: revoking.map((x) => x.id), reason }}
          onDone={() => { setRevoking(null); setReason(null); void load(); }} />
      )}
    </div>
  );
}
