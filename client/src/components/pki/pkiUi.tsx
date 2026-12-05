import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';
import i18n from 'i18next';
import toast from 'react-hot-toast';
import { ExternalLink } from 'lucide-react';
import {
  getAt, setAt, deleteAt,
  type CredentialIssuanceState, type CredentialTemplateView, type PkiConnectorState,
} from '@obligarth/shared';
import { isStepUpHandled } from '@/api/client';
import { pkiApi } from '@/api/pki.api';
import { apiErrorBody, apiErrorMessage } from '@/utils/apiError';
import { chipCls, type PathFieldProps } from '@/components/forms';
import { Pill, type PillTone } from '@/components/mdm/apps/appsUi';
import { useAuthStore } from '@/store/authStore';

// Small pieces shared by the console of the dynamic certificates (P0-3 §6): the state pills, the translation of the
// error codes of /api/mdm/pki (snake_case codes the generic translator does not read), the templates as the policy
// editor sees them, and the template picker of a credential.identity item.

/** May the user write (mdm.certificates.manage, or a platform administrator)? The server checks each call. */
export function usePkiManage(): boolean {
  const { isAdmin, permissions } = useAuthStore();
  return isAdmin() || (permissions?.tenantCapabilities ?? []).includes('mdm.certificates.manage');
}

export const ISSUANCE_TONE: Record<CredentialIssuanceState, PillTone> = {
  preparing: 'blue', ready: 'blue', delivering: 'blue', issued: 'green', failed: 'red', superseded: 'gray',
  revoking: 'amber', revoked: 'gray', revocation_manual: 'amber', expired: 'gray',
};

const ISSUANCE_FALLBACK: Record<CredentialIssuanceState, string> = {
  preparing: 'Being prepared', ready: 'Ready', delivering: 'Being delivered', issued: 'Issued', failed: 'Failed',
  superseded: 'Replaced', revoking: 'Being revoked', revoked: 'Revoked', revocation_manual: 'To revoke by hand', expired: 'Expired',
};

export const issuanceStateLabel = (s: CredentialIssuanceState): string =>
  i18n.t(`pki.states.${s}`, { defaultValue: '' }) || ISSUANCE_FALLBACK[s] || s;

export function IssuanceStatePill({ state }: { state: CredentialIssuanceState }) {
  useTranslation();
  return <Pill tone={ISSUANCE_TONE[state] ?? 'gray'}>{issuanceStateLabel(state)}</Pill>;
}

const CONNECTOR_TONE: Record<PkiConnectorState, PillTone> = { provisioning: 'blue', active: 'green', error: 'red', disabled: 'gray', retired: 'gray' };
const CONNECTOR_FALLBACK: Record<PkiConnectorState, string> = {
  provisioning: 'Being created', active: 'Active', error: 'Error', disabled: 'Disabled', retired: 'Retired',
};

export function ConnectorStatePill({ state }: { state: PkiConnectorState }) {
  const { t } = useTranslation();
  return <Pill tone={CONNECTOR_TONE[state] ?? 'gray'}>{t(`pki.connectors.states.${state}`, { defaultValue: '' }) || CONNECTOR_FALLBACK[state] || state}</Pill>;
}

/** The text of a code of the PKI (an error, a test result, a validation issue), or null when the console has none. */
export function pkiCodeText(code: string | null | undefined): string | null {
  if (!code || !/^[A-Za-z][A-Za-z0-9_]*$/.test(code)) return null;
  const key = `pki.errors.${code}`;
  return i18n.exists(key) ? i18n.t(key) : null;
}

/** The message of a failed call of /api/mdm/pki: its code translated, the issues of a template listed. */
export function pkiErrorText(err: unknown): string {
  const body = apiErrorBody(err);
  const own = pkiCodeText(body?.code);
  const details = body?.details && typeof body.details === 'object' ? (body.details as Record<string, unknown>) : null;
  const issues = Array.isArray(details?.issues) ? (details!.issues as Array<{ path?: unknown; code?: unknown }>) : [];
  const issueText = issues.slice(0, 5).map((i) => {
    const code = typeof i.code === 'string' ? i.code : '';
    const path = typeof i.path === 'string' && i.path ? `${i.path}: ` : '';
    return `${path}${pkiCodeText(code) ?? code}`;
  }).join(' · ');
  // connector_in_use / template_in_use name what still uses the object.
  const users = (Array.isArray(details?.policies) ? details!.policies : Array.isArray(details?.templates) ? details!.templates : []) as Array<Record<string, unknown>>;
  const userText = users.slice(0, 5).map((u) => String(u?.name ?? u?.label ?? u?.id ?? '')).filter(Boolean).join(', ');
  const head = own ?? apiErrorMessage(err);
  const extra = [issueText, userText].filter(Boolean).join(' · ');
  return extra ? `${head} (${extra})` : head;
}

export function pkiErrorToast(err: unknown): void {
  if (!isStepUpHandled(err)) toast.error(pkiErrorText(err), { duration: 8000 });
}

export const formatDay = (iso: string | null | undefined): string => {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleDateString();
};

/** Days left before a date (negative once past), null when unknown. */
export function daysLeft(iso: string | null | undefined, now = Date.now()): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? Math.floor((t - now) / 86_400_000) : null;
}

// ── The templates in the policy editor ───────────────────────────────────────

let templatesPromise: Promise<CredentialTemplateView[]> | null = null;

/** The templates of the tenant, read once per page load for the editor (an empty list when the user cannot read
 *  them). `refresh` reads them again. */
export function useCredentialTemplates(): { templates: CredentialTemplateView[]; loading: boolean; refresh: () => void } {
  const [templates, setTemplates] = useState<CredentialTemplateView[]>([]);
  const [loading, setLoading] = useState(true);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let alive = true;
    if (!templatesPromise) templatesPromise = pkiApi.templates().catch(() => { templatesPromise = null; return []; });
    setLoading(true);
    templatesPromise.then((list) => { if (alive) { setTemplates(list); setLoading(false); } });
    return () => { alive = false; };
  }, [tick]);
  return { templates, loading, refresh: () => { templatesPromise = null; setTick((n) => n + 1); } };
}

/** The template of a credential.identity item (its templateId key): the active templates that name apple, as chips. */
export function CredentialTemplateField({ root, path, onChange, disabled, label }: PathFieldProps) {
  const { t } = useTranslation();
  const { templates, loading } = useCredentialTemplates();
  const value = getAt(root, path);
  const chosen = typeof value === 'string' ? value.toLowerCase() : null;
  const offered = templates.filter((x) => x.state === 'active' && x.platforms.includes('apple'));
  const known = chosen ? templates.find((x) => x.id.toLowerCase() === chosen) : undefined;
  return (
    <div className="space-y-1.5" data-credential-template>
      <div role="group" aria-label={label} className="flex flex-wrap gap-1.5">
        {offered.map((x) => {
          const on = x.id.toLowerCase() === chosen;
          return (
            <button key={x.id} type="button" aria-pressed={on} disabled={disabled} className={chipCls(on)} data-template-id={x.id}
              onClick={() => onChange(on ? deleteAt(root, path) : setAt(root, path, x.id))}>
              {x.label} · {x.protocol.toUpperCase()}
            </button>
          );
        })}
      </div>
      {!loading && offered.length === 0 && (
        <p className="text-[11px] text-text-muted">{t('pki.editor.noTemplate') || 'No active certificate template for Apple devices in this tenant.'}</p>
      )}
      {chosen && !loading && (!known || known.state !== 'active') && (
        <p className="text-[11px] text-red-400">{t('pki.errors.credential_unknown') || 'The certificate template is unknown or retired.'}</p>
      )}
      {chosen && known && !known.platforms.includes('apple') && (
        <p className="text-[11px] text-red-400">{t('pki.errors.credential_platform') || 'The certificate template does not name Apple devices.'}</p>
      )}
      <p className="flex flex-wrap items-center gap-1 text-[11px] text-text-muted">
        {t('pki.editor.templateHint') || 'The device requests its own certificate from the template; the Wi-Fi, VPN, mail or DNS keys reference this item.'}
        <Link to="/certificates?tab=templates" className="inline-flex items-center gap-0.5 text-accent hover:underline">
          {t('pki.editor.manageTemplates') || 'Certificate templates'}<ExternalLink className="h-3 w-3" />
        </Link>
      </p>
    </div>
  );
}
