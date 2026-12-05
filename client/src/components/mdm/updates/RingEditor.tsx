import { useTranslation } from 'react-i18next';
import { Check, Trash2 } from 'lucide-react';
import {
  OS_UPDATE_DEFAULT_RINGS, OS_UPDATE_LIMITS, type OsCampaignRing, type OsCampaignRingInput, type OsRingStartMode,
} from '@obligarth/shared';
import { GroupTreeMultiSelect } from '@/components/automation/GroupTreeMultiSelect';
import { DeviceMultiSelect } from '@/components/common/DeviceMultiSelect';
import { Input } from '@/components/common/Input';
import { ToggleSwitch } from '@/components/common/ToggleSwitch';
import { ChoicePill } from '@/components/mdm/apps/appsUi';
import type { OsSmartGroupOption } from '@/api/osUpdates.api';

// One ring of a campaign in the wizard (P0-8 §6): its targets (groups, dynamic groups, devices, the rest of the
// fleet on the last ring only) or its schedule (start mode, observation, deadline offset and time).

export interface RingForm {
  name: string;
  startMode: OsRingStartMode;
  soakDays: number;
  deadlineOffsetDays: number;
  deadlineTime: string;
  groups: number[];
  smartGroups: number[];
  devices: number[];
  remainder: boolean;
}

export function defaultRingForms(): RingForm[] {
  return OS_UPDATE_DEFAULT_RINGS.map((r, i) => ({
    name: r.name, startMode: r.startMode, soakDays: r.soakDays, deadlineOffsetDays: r.deadlineOffsetDays, deadlineTime: r.deadlineTime,
    groups: [], smartGroups: [], devices: [], remainder: i === OS_UPDATE_DEFAULT_RINGS.length - 1,
  }));
}

export function newRingForm(position: number): RingForm {
  const last = OS_UPDATE_DEFAULT_RINGS[OS_UPDATE_DEFAULT_RINGS.length - 1];
  return {
    name: `Ring ${position}`, startMode: 'auto', soakDays: last.soakDays, deadlineOffsetDays: last.deadlineOffsetDays,
    deadlineTime: last.deadlineTime, groups: [], smartGroups: [], devices: [], remainder: false,
  };
}

export function ringFormsOf(rings: OsCampaignRing[]): RingForm[] {
  return rings.slice().sort((a, b) => a.position - b.position).map((r) => ({
    name: r.name, startMode: r.startMode, soakDays: r.soakDays, deadlineOffsetDays: r.deadlineOffsetDays,
    deadlineTime: (r.deadlineTime || OS_UPDATE_LIMITS.defaultDeadlineTime).slice(0, 5),
    groups: r.targets.filter((x) => x.scope === 'group' && x.groupId !== null).map((x) => Number(x.groupId)),
    smartGroups: r.targets.filter((x) => x.scope === 'smart_group' && x.smartGroupId !== null).map((x) => Number(x.smartGroupId)),
    devices: r.targets.filter((x) => x.scope === 'device' && x.deviceId !== null).map((x) => Number(x.deviceId)),
    remainder: r.targets.some((x) => x.scope === 'remainder'),
  }));
}

export function ringInputsOf(forms: RingForm[]): OsCampaignRingInput[] {
  return forms.map((f, i) => ({
    name: f.name.trim(), startMode: f.startMode, soakDays: f.soakDays, deadlineOffsetDays: f.deadlineOffsetDays, deadlineTime: f.deadlineTime,
    targets: [
      ...f.groups.map((id) => ({ scope: 'group' as const, id })),
      ...f.smartGroups.map((id) => ({ scope: 'smart_group' as const, id })),
      ...f.devices.map((id) => ({ scope: 'device' as const, id })),
      ...(f.remainder && i === forms.length - 1 ? [{ scope: 'remainder' as const, id: null }] : []),
    ],
  }));
}

export const ringTargetCount = (f: RingForm, last: boolean): number =>
  f.groups.length + f.smartGroups.length + f.devices.length + (f.remainder && last ? 1 : 0);

/** The latest deadline of the plan, in days from the launch: the soak of every ring up to it plus its offset. */
export function latestDeadlineDays(forms: RingForm[]): number {
  let start = 0;
  let latest = 0;
  for (const f of forms) {
    start += f.soakDays;
    latest = Math.max(latest, start + f.deadlineOffsetDays);
  }
  return latest;
}

const clampInt = (v: string, min: number, max: number): number => {
  const n = Math.round(Number(v));
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : min;
};

function SmartGroupList({ options, selected, onChange }: { options: OsSmartGroupOption[]; selected: number[]; onChange: (ids: number[]) => void }) {
  const { t } = useTranslation();
  if (!options.length) return <p className="text-xs text-text-muted">{t('osUpdates.wizard.noSmartGroups') || 'No dynamic group in this tenant.'}</p>;
  return (
    <ul className="max-h-48 overflow-auto rounded-lg bg-bg-tertiary/40">
      {options.map((g) => {
        const on = selected.includes(g.id);
        return (
          <li key={g.id}>
            <button type="button" role="checkbox" aria-checked={on} data-testid="os-ring-smart-group"
              onClick={() => onChange(on ? selected.filter((x) => x !== g.id) : [...selected, g.id])}
              className={`flex w-full items-center gap-2 px-3 py-1.5 text-left text-sm hover:bg-bg-tertiary coarse:min-h-10 ${on ? 'text-text-primary' : 'text-text-secondary'}`}>
              <span className={`flex h-4 w-4 shrink-0 items-center justify-center rounded ${on ? 'bg-accent text-white' : 'bg-bg-secondary'}`}>{on && <Check size={12} />}</span>
              <span className="truncate">{g.name}</span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

export function RingEditor({ ring, position, last, mode, smartGroups, onChange, onRemove }: {
  ring: RingForm; position: number; last: boolean; mode: 'targets' | 'schedule';
  smartGroups: OsSmartGroupOption[]; onChange: (next: RingForm) => void; onRemove?: () => void;
}) {
  const { t } = useTranslation();
  const set = (patch: Partial<RingForm>) => onChange({ ...ring, ...patch });

  return (
    <section className="space-y-3 rounded-xl bg-bg-secondary p-4" data-testid="os-ring-editor" aria-label={`${position}. ${ring.name}`}>
      <div className="flex flex-wrap items-end gap-2">
        <span className="pb-2 text-sm font-semibold text-text-muted tabular-nums">{position}.</span>
        <div className="min-w-0 flex-1">
          <Input label={t('osUpdates.wizard.ringName') || 'Ring name'} value={ring.name} maxLength={OS_UPDATE_LIMITS.ringNameMax}
            disabled={mode !== 'targets'} onChange={(e) => set({ name: e.target.value })} />
        </div>
        {onRemove && mode === 'targets' && (
          <button type="button" onClick={onRemove} aria-label={t('osUpdates.wizard.removeRing') || 'Remove the ring'}
            className="mb-0.5 rounded-lg p-2 text-text-muted hover:bg-bg-tertiary hover:text-red-400 coarse:min-h-10 coarse:min-w-10">
            <Trash2 size={16} />
          </button>
        )}
      </div>

      {mode === 'targets' && (
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="min-w-0 space-y-1.5">
            <p className="text-xs font-medium text-text-secondary">{t('osUpdates.wizard.groups') || 'Groups'} ({ring.groups.length})</p>
            <GroupTreeMultiSelect selectedIds={ring.groups} onChange={(groups) => set({ groups })} />
          </div>
          <div className="min-w-0 space-y-1.5">
            <p className="text-xs font-medium text-text-secondary">{t('osUpdates.wizard.smartGroups') || 'Dynamic groups'} ({ring.smartGroups.length})</p>
            <SmartGroupList options={smartGroups} selected={ring.smartGroups} onChange={(ids) => set({ smartGroups: ids })} />
          </div>
          <div className="min-w-0 space-y-1.5">
            <p className="text-xs font-medium text-text-secondary">{t('osUpdates.wizard.devices') || 'Devices'} ({ring.devices.length})</p>
            <DeviceMultiSelect selectedIds={ring.devices} onChange={(devices) => set({ devices })} />
          </div>
          {last && (
            <div className="lg:col-span-3">
              <ToggleSwitch checked={ring.remainder} onChange={(remainder) => set({ remainder })}
                label={t('osUpdates.wizard.remainder') || 'The rest of the fleet'}
                description={t('osUpdates.wizard.remainderHint') || 'Every eligible device that no earlier ring takes, resolved when the ring starts.'} />
            </div>
          )}
        </div>
      )}

      {mode === 'schedule' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t('osUpdates.wizard.startMode') || 'Start'}>
            <span className="text-xs font-medium text-text-secondary">{t('osUpdates.wizard.startMode') || 'Start'}</span>
            <ChoicePill active={ring.startMode === 'auto'} onClick={() => set({ startMode: 'auto' })}>{t('osUpdates.wizard.startAuto') || 'Automatic'}</ChoicePill>
            <ChoicePill active={ring.startMode === 'manual'} onClick={() => set({ startMode: 'manual' })}>{t('osUpdates.wizard.startManual') || 'By hand'}</ChoicePill>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Input label={t('osUpdates.wizard.soakDays') || 'Observation (days)'} inputMode="numeric" value={String(ring.soakDays)}
              disabled={position === 1} onChange={(e) => set({ soakDays: clampInt(e.target.value, 0, OS_UPDATE_LIMITS.soakDaysMax) })} />
            <Input label={t('osUpdates.wizard.deadlineOffset') || 'Deadline (days after the start)'} inputMode="numeric" value={String(ring.deadlineOffsetDays)}
              onChange={(e) => set({ deadlineOffsetDays: clampInt(e.target.value, 0, OS_UPDATE_LIMITS.deadlineOffsetMaxDays) })} />
            <Input label={t('osUpdates.wizard.deadlineTime') || 'Deadline time (device local, HH:MM)'} value={ring.deadlineTime} maxLength={5}
              pattern="([01][0-9]|2[0-3]):[0-5][0-9]" onChange={(e) => set({ deadlineTime: e.target.value })} />
          </div>
        </div>
      )}
    </section>
  );
}
