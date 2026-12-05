// =============================================================================
// The model of the forms the policy editor generates for the Apple types
// (lot P0-2 §4.3-4.5, §5): the groups of intention, the display hints of a
// key, the presets, the references between payloads, the summary of a type
// (the picker of the editor) and its detail (the form of an item). Served by
// GET /api/mdm/schema/apple?summary=1 and GET /api/mdm/schema/apple/:type/form;
// the hints come from the server's form overlay (formOverlay.ts), the help
// from Apple's schema. Shared bricks of the generated forms (P0-7, P0-3).
// =============================================================================
import type { JsonValue, PolicyVariable } from '../policyContent';
import type { MergeDescriptor } from './keys';
import type { AppleOs, SchemaEntry, SchemaFamily } from './catalog';

/** The groups of intention, in the order the editor lists them: the groups of the types first, then the groups of
 *  the keys of the restrictions (com.apple.applicationaccess). */
export const APPLE_FORM_GROUPS = [
  'security', 'network', 'accounts', 'sso', 'web', 'apps', 'notifications', 'intelligence', 'updates', 'device',
  'certificates', 'settings', 'other',
  'restrictions_apps_store', 'restrictions_icloud', 'restrictions_sharing', 'restrictions_accounts', 'restrictions_network',
  'restrictions_safari', 'restrictions_intelligence', 'restrictions_siri', 'restrictions_media', 'restrictions_device',
  'restrictions_security',
] as const;

export type AppleFormGroup = typeof APPLE_FORM_GROUPS[number];

/** The widget a key needs beyond the one its schema type gives. */
export type UiWidget = 'secret' | 'file' | 'url' | 'multiline' | 'appPicker' | 'payloadRef' | 'vpnUuid';

/** Display hints of a key (by the dotted path of the schema, array elements by their subkey's name). */
export interface UiHint {
  widget?: UiWidget;
  /** Never shown in the form (kept as it is in the value). */
  hidden?: boolean;
  /** Position among its siblings (lower first; the instance key is 0); the schema's order otherwise. */
  order?: number;
  /** Group of intention of the key (the restrictions). */
  group?: AppleFormGroup;
  /** 'file': the largest file accepted, in bytes. */
  maxBytes?: number;
  /** 'file': the accepted types (an accept attribute: '.cer,.pem'). */
  accept?: string;
  /** The key is superseded by a key of another type from an OS version (the editor says so). */
  supersededBy?: { type: string; from: string };
  /** Changing the key can cut the device from the network (shown in the impact preview). */
  networkCritical?: boolean;
  /** Text keys: the policy variables suggested first ({{user.email}} for an account's address), resolved per device. */
  suggestedVariables?: PolicyVariable[];
  /** The names of the values of a key (or of the elements of an array): those Apple enumerates are shown by these
   *  names (the EAP methods of a Wi-Fi network: 13 EAP-TLS, 25 PEAP...); for a key Apple does not enumerate, the values
   *  offered (a value outside the list is still accepted). */
  choices?: Array<{ value: JsonValue; label: string }>;
}

/** A preset offered when an item of the type is added: its title is translated by the console under
 *  policies.presets.<id>. Public values only, never a customer's. */
export interface AppleFormPreset {
  id: string;
  values: Record<string, JsonValue>;
  /** The variant of the type the values are of. */
  variant?: string;
}

/** A key holding a reference to another item of the same version ({"$payloadRef": "<item uuid>"}). */
export interface PayloadRefSpec {
  /** The types the referenced item may be of. */
  accepts: string[];
  /** An array of references. */
  many?: boolean;
  /** Types planned but not offered yet: shown greyed by the picker (none since P0-3 T4: SCEP and ACME go through a
   *  credential.identity item). */
  planned?: string[];
}

/** Why a type of the catalog is greyed (not offered): its overlay disables it, macOS only (D43, P0-6), it needs an
 *  asset or a secret a declaration cannot carry yet (P0-3), or it is not qualified yet. */
export type AppleGreyReason = 'not_qualified' | 'macos_pending' | 'requires_asset' | 'disabled';

/** A type in the picker of the editor (no keys: the summary stays small). */
export interface AppleFormTypeSummary {
  type: string;
  family: SchemaFamily;
  title: string;
  /** The Apple OSes supporting the type, with the version that introduced it. */
  os: Partial<Record<AppleOs, string>>;
  enabled: boolean;
  group: AppleFormGroup;
  greyReason?: AppleGreyReason;
  /** Profile payloads: several items of the type in a profile. */
  multiple?: boolean;
  /** Declarations: how several declarations of the type apply. */
  apply?: string;
  /** Number of presets offered at the addition. */
  presets: number;
  /** The type can cut a device from the network (global proxy, encrypted DNS): shown in the impact preview. */
  networkCritical?: boolean;
}

/** The form of a type: its schema, how it resolves, the help (Apple's text in English: '' for the type, the dotted
 *  path of a key, '(<variant id>)' and '(<variant id>).<path>' for a variant), the hints, the presets, the
 *  references, the keys holding secrets (their purpose only, never a value). */
export interface AppleFormTypeDetail {
  entry: SchemaEntry;
  descriptor: MergeDescriptor;
  help: Record<string, string>;
  ui: Record<string, UiHint>;
  presets: AppleFormPreset[];
  payloadRefs: Record<string, PayloadRefSpec>;
  secretKeys: Record<string, string>;
  forbiddenOwnerships: string[];
  enabled: boolean;
  greyReason?: AppleGreyReason;
  /** The type can cut a device from the network (global proxy, encrypted DNS): shown in the impact preview. */
  networkCritical?: boolean;
}

/** The marker of a reference to another item of the same version: {"$payloadRef": "<uuid v4 of the item>"}. */
export const PAYLOAD_REF_MARKER = '$payloadRef';

const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

/** Is a value a reference to an item ({"$payloadRef": "<uuid v4>"}, that key only)? */
export function isPayloadRef(v: unknown): v is { $payloadRef: string } {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const keys = Object.keys(v);
  if (keys.length !== 1 || keys[0] !== PAYLOAD_REF_MARKER) return false;
  const id = (v as Record<string, unknown>)[PAYLOAD_REF_MARKER];
  return typeof id === 'string' && UUID_V4_RE.test(id);
}

/** The item ids a value references ({"$payloadRef"}), lower case, each once: the companions of a contribution (server),
 *  the items an item of the editor depends on (a warning before one is deleted). */
export function payloadRefsOf(value: unknown, out: Set<string> = new Set(), depth = 0): Set<string> {
  if (depth > 64 || value === null || typeof value !== 'object') return out;
  if (isPayloadRef(value)) {
    out.add(value.$payloadRef.toLowerCase());
    return out;
  }
  for (const v of Array.isArray(value) ? value : Object.values(value as Record<string, unknown>)) payloadRefsOf(v, out, depth + 1);
  return out;
}
