import {
  AGENT_KIOSK_KEY, AGENT_SCREEN_LOCK_KEY, agentAppConfigKey, agentCertKey, agentDpmKey, agentFileKey, agentGrantKey, agentKnoxKey, agentRemovedAppKey, agentRequiredAppKey, agentWifiKey, agentWifiRemoveKey,
  isAgentTemplateVariable,
  variablesInString,
  type AgentTemplateVariable, type JsonValue, type LegacyAgentPolicySection,
} from '@obligarth/shared';
import { valueHashOf } from '../policies/contributions';

// =============================================================================
// What the section legacyAgent of a policy version brings to the resolution
// (lot PONT-POL §5.3): one setting key per inheritable unit — a file by its id
// (agent:file[<id>]), a network by its SSID (agent:wifi[<ssid>]), a network to
// remove (agent:wifi.remove[<ssid>]), the kiosk as a whole (agent:kiosk), a
// device-administrator or Knox field (agent:dpm.<f>, agent:knox.<f>), a CA
// (agent:cert[<id>]), the managed configuration of an app (agent:appconfig:<id>,
// lot P1-QR §6 ter, its value {package, entries}), the screen lock PIN
// (agent:screenLock, agent 1.5.3, its value {pinTemplate}), a runtime permission grant
// (agent:grant[<package>/<permission>], agent 1.4.0, its value {package, permission, state}), a required app
// (agent:requiredApp[<package>], its value {packageId, mode}: server-side only,
// resolved like the others but never compiled for the agent, see
// legacyAgent/policyChannel.ts and requiredApps.ts), an app to remove (agent:removedApp[<package>], its value true:
// server-side only too, legacyAgent/removedApps.ts). The value is kept as the version stores it: secrets as
// references, templates as templates; its hash never derives from a secret.
// The variables come only from the text of a file template (A5) and from the
// templates of the entries of a managed configuration, and from the template of the screen lock PIN. Only a
// validated section is read.
// =============================================================================

export interface LegacyAgentContribution {
  settingKey: string;
  value: JsonValue;
  valueHash: string;
  variables: AgentTemplateVariable[];
}

/** The contributions of a section, sorted by setting key. */
export function legacyAgentContributions(section: LegacyAgentPolicySection | undefined | null): LegacyAgentContribution[] {
  const out: LegacyAgentContribution[] = [];
  const seen = new Set<string>();
  if (!section || typeof section !== 'object' || Array.isArray(section)) return out;
  const push = (settingKey: string, value: JsonValue, variables: AgentTemplateVariable[] = []): void => {
    if (seen.has(settingKey)) return;
    seen.add(settingKey);
    out.push({ settingKey, value, valueHash: valueHashOf(value), variables });
  };
  for (const f of section.files ?? []) {
    if (!f || typeof f.id !== 'string') continue;
    const { id: _id, ...value } = f;
    const vars = f.source?.kind === 'template' && typeof f.source.text === 'string'
      ? variablesInString(f.source.text, isAgentTemplateVariable).known : [];
    push(agentFileKey(f.id), value as unknown as JsonValue, vars);
  }
  for (const w of section.wifi ?? []) if (w && typeof w.ssid === 'string') push(agentWifiKey(w.ssid), w as unknown as JsonValue);
  for (const s of section.wifiRemove ?? []) if (typeof s === 'string') push(agentWifiRemoveKey(s), true);
  if (section.kiosk) push(AGENT_KIOSK_KEY, section.kiosk as unknown as JsonValue);
  for (const [field, v] of Object.entries(section.dpm ?? {})) push(agentDpmKey(field), v);
  for (const [field, v] of Object.entries(section.knox ?? {})) push(agentKnoxKey(field), v);
  for (const c of section.certs ?? []) {
    if (!c || typeof c.id !== 'string') continue;
    const { id: _id, ...value } = c;
    push(agentCertKey(c.id), value as unknown as JsonValue);
  }
  for (const a of section.appConfigs ?? []) {
    if (!a || typeof a.id !== 'string') continue;
    const { id: _id, ...value } = a;
    const vars: AgentTemplateVariable[] = [];
    for (const e of Array.isArray(a.entries) ? a.entries : []) {
      if (typeof e?.template !== 'string') continue;
      for (const v of variablesInString(e.template, isAgentTemplateVariable).known) if (!vars.includes(v)) vars.push(v);
    }
    push(agentAppConfigKey(a.id), value as unknown as JsonValue, vars);
  }
  // The screen lock PIN (agent 1.5.3): its value the template as stored ({pinTemplate}), never a rendered PIN.
  if (section.screenLock && typeof section.screenLock.pinTemplate === 'string') {
    const tpl = section.screenLock.pinTemplate;
    push(AGENT_SCREEN_LOCK_KEY, { pinTemplate: tpl }, variablesInString(tpl, isAgentTemplateVariable).known);
  }
  // A runtime permission grant (agent:grant[<package>/<permission>], agent 1.4.0): its value {package, permission, state}.
  for (const g of section.permissionGrants ?? []) {
    if (!g || typeof g.package !== 'string' || typeof g.permission !== 'string') continue;
    push(agentGrantKey(g.package, g.permission), { package: g.package, permission: g.permission, state: g.state } as JsonValue);
  }
  for (const r of section.requiredApps ?? []) {
    if (r && typeof r.packageName === 'string') push(agentRequiredAppKey(r.packageName), { packageId: r.packageId, mode: r.mode } as JsonValue);
  }
  for (const p of section.removedApps ?? []) if (typeof p === 'string') push(agentRemovedAppKey(p), true);
  return out.sort((x, y) => (x.settingKey < y.settingKey ? -1 : x.settingKey > y.settingKey ? 1 : 0));
}
