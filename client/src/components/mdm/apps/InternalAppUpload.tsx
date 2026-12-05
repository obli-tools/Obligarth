import { useEffect, useRef, useState, type DragEvent } from 'react';
import { useTranslation } from 'react-i18next';
import toast from 'react-hot-toast';
import { UploadCloud } from 'lucide-react';
import type { InternalAppUploadResult, IpaSigningInfo } from '@obligarth/shared';
import { mdmApi, type InternalAppCreated } from '@/api/mdm.api';
import { Button } from '@/components/common/Button';
import { apiErrorMessage } from '@/utils/apiError';
import { FilePickButton, Pill, errorToast, expiryTone, formatBytes, formatDay } from './appsUi';

// The tab "Internal app (IPA)" (P0-7 §6): the file dropped or chosen is sent as a stream with its progress, the server
// reads it and says what it found (team, kind of profile, deadlines, version, minimum OS, platforms, the app of the
// catalog it would become a version of); the second step creates the version (and the app when needed). Also used by
// the section Versions of an internal app (`appId`: a new version of that app).

const isIpaSigning = (s: unknown): s is IpaSigningInfo => !!s && typeof s === 'object' && 'profileKind' in s;

export function InternalAppUpload({ appId, onCreated }: { appId?: number; onCreated: (out: InternalAppCreated) => void }) {
  const { t } = useTranslation();
  const [progress, setProgress] = useState<number | null>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [result, setResult] = useState<InternalAppUploadResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [over, setOver] = useState(false);
  const [creating, setCreating] = useState(false);
  const abort = useRef<AbortController | null>(null);
  useEffect(() => () => abort.current?.abort(), []);

  const send = async (file: File) => {
    abort.current?.abort();
    const ctl = new AbortController();
    abort.current = ctl;
    setFileName(file.name);
    setResult(null);
    setError(null);
    setProgress(0);
    try {
      const r = await mdmApi.uploadInternalApp(file, (f) => setProgress(f), ctl.signal);
      setResult(r);
    } catch (err) {
      if (!ctl.signal.aborted) setError(apiErrorMessage(err));
    } finally {
      if (abort.current === ctl) setProgress(null);
    }
  };
  const drop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setOver(false);
    const f = e.dataTransfer.files?.[0];
    if (f && progress === null) void send(f);
  };
  const create = async () => {
    if (!result) return;
    setCreating(true);
    try {
      const target = appId ?? result.parsed.existingAppId ?? undefined;
      const out = await mdmApi.createInternalApp({ sha256: result.sha256, ...(target ? { appId: target } : {}) });
      toast.success(out.appCreated ? (t('apps.internal.created') || 'Internal app added to the catalog') : (t('apps.internal.versionAdded') || 'Version added'));
      onCreated(out);
    } catch (err) { errorToast(err); } finally { setCreating(false); }
  };

  const signing = result && isIpaSigning(result.parsed.signing) ? result.parsed.signing : null;
  const p = result?.parsed;
  return (
    <div className="space-y-3 text-sm">
      <div onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)} onDrop={drop} data-testid="ipa-drop"
        className={`flex flex-col items-center gap-2 rounded-xl px-4 py-6 text-center transition-colors ${over ? 'bg-accent/10' : 'bg-bg-secondary'}`}>
        <UploadCloud className="h-7 w-7 text-text-muted" />
        <p className="text-text-secondary">{t('apps.internal.dropHint') || 'Drop an IPA file here'}</p>
        <FilePickButton accept=".ipa,application/octet-stream" onFile={(f) => void send(f)} disabled={progress !== null} testId="ipa-input">
          {t('apps.internal.choose') || 'Choose a file'}
        </FilePickButton>
        <p className="text-xs text-text-muted">{t('apps.internal.limitHint') || 'Signed with an Enterprise or ad hoc profile; development builds are refused.'}</p>
      </div>
      {progress !== null && (
        <div className="space-y-1" data-testid="ipa-progress">
          <p className="truncate text-xs text-text-muted">{t('apps.internal.uploading', { name: fileName ?? '' }) || `Sending ${fileName ?? ''}…`}</p>
          <div className="h-2 overflow-hidden rounded-full bg-bg-tertiary" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(progress * 100)}>
            <div className="h-full bg-accent transition-[width]" style={{ width: `${Math.round(progress * 100)}%` }} />
          </div>
          <p className="text-right text-xs tabular-nums text-text-muted">{Math.round(progress * 100)} %</p>
        </div>
      )}
      {error && <p className="text-sm text-red-400" data-testid="ipa-error">{error}</p>}
      {p && result && (
        <div className="space-y-3 rounded-xl bg-bg-secondary p-3" data-testid="ipa-check">
          <div>
            <p className="font-semibold text-text-primary">{p.name}</p>
            <p className="break-all font-mono text-xs text-text-muted">{p.identifier}</p>
          </div>
          <dl className="grid grid-cols-1 gap-x-4 gap-y-2 text-xs sm:grid-cols-2">
            <Row label={t('apps.internal.version') || 'Version'} value={p.shortVersion ? `${p.shortVersion} (${p.bundleVersion})` : p.bundleVersion} />
            <Row label={t('apps.internal.minimumOs') || 'Minimum OS'} value={p.minimumOsVersion ?? '—'} />
            <Row label={t('apps.internal.size') || 'Size'} value={formatBytes(result.size)} />
            <div><dt className="text-text-muted">{t('apps.platforms') || 'Platforms'}</dt>
              <dd className="mt-0.5 flex flex-wrap gap-1">{p.supportedPlatforms.length ? p.supportedPlatforms.map((x) => <Pill key={x} tone="blue">{x}</Pill>) : '—'}</dd></div>
            {signing && (
              <>
                <Row label={t('apps.internal.team') || 'Team'} value={signing.teamName ? `${signing.teamName} (${signing.teamId})` : signing.teamId} />
                <div><dt className="text-text-muted">{t('apps.internal.profileKind') || 'Profile'}</dt>
                  <dd className="mt-0.5 flex flex-wrap gap-1">
                    {signing.profileKind === 'enterprise'
                      ? <Pill tone="violet">{t('apps.internal.enterprise') || 'Enterprise'}</Pill>
                      : <Pill tone="blue">{t('apps.internal.adHoc', { count: p.provisionedDevices ?? 0 }) || `Ad hoc · ${p.provisionedDevices ?? 0} device(s)`}</Pill>}
                  </dd></div>
                <div><dt className="text-text-muted">{t('apps.internal.profileExpires') || 'Profile expires'}</dt>
                  <dd className="mt-0.5"><Pill tone={expiryTone(signing.profileExpiresAt)}>{formatDay(signing.profileExpiresAt)}</Pill></dd></div>
                <div><dt className="text-text-muted">{t('apps.internal.certExpires') || 'Certificate expires'}</dt>
                  <dd className="mt-0.5"><Pill tone={expiryTone(signing.certExpiresAt)}>{formatDay(signing.certExpiresAt)}</Pill></dd></div>
              </>
            )}
          </dl>
          {p.existingAppId && !appId && <p className="text-xs text-text-muted">{t('apps.internal.existingApp') || 'This app is already in the catalog: the file becomes a new version of it.'}</p>}
          <div className="flex justify-end">
            <Button size="sm" loading={creating} onClick={create}>
              {appId || p.existingAppId ? (t('apps.internal.addVersion') || 'Add the version') : (t('common.create') || 'Create')}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return <div><dt className="text-text-muted">{label}</dt><dd className="text-text-primary">{value}</dd></div>;
}
