import { z } from 'zod';
import {
  CREDENTIAL_KEY_TYPES, CREDENTIAL_PLATFORMS, CREDENTIAL_PROTOCOLS, CREDENTIAL_REVOKE_REASONS, CREDENTIAL_SAN_KEYS,
  PKI_CHALLENGE_MODES, PKI_CONNECTOR_KINDS, PKI_LIMITS,
} from '@obligarth/shared';

// =============================================================================
// Dynamic certificates, the input schemas of the routes (P0-3 §5; the types live in shared/src/mdm/pki.ts, which has
// no zod). Shapes and bounds only: the rules between fields are model.ts's validateTemplate and the service's.
// =============================================================================

const CONTROL_RE = /[\x00-\x1f\x7f]/;
const text = (max: number) => z.string().trim().min(1).max(max).refine((s) => !CONTROL_RE.test(s), 'control characters');
const url = z.string().trim().max(PKI_LIMITS.urlMax).regex(/^https?:\/\/[^\s\x00-\x1f\x7f]+$/);
const httpsUrl = z.string().trim().max(PKI_LIMITS.urlMax).regex(/^https:\/\/[^\s\x00-\x1f\x7f]+$/);
const pem = z.string().max(PKI_LIMITS.pemMax).regex(/^-----BEGIN CERTIFICATE-----/);
const oid = z.string().regex(/^[0-2](\.[0-9]{1,10}){1,20}$/);

export const subjectSchema = z.array(
  z.array(z.tuple([z.string().min(1).max(64), z.string().min(1).max(PKI_LIMITS.subjectValueMax)])).min(1).max(8),
).min(1).max(PKI_LIMITS.subjectRdnMax);

export const sanSchema = z.object(
  Object.fromEntries(CREDENTIAL_SAN_KEYS.map((k) => [k, z.string().min(1).max(PKI_LIMITS.sanValueMax).optional()])) as
    Record<typeof CREDENTIAL_SAN_KEYS[number], z.ZodOptional<z.ZodString>>,
).strict();

export const connectorCreateSchema = z.object({
  kind: z.enum(PKI_CONNECTOR_KINDS),
  label: text(PKI_LIMITS.labelMax),
  scepUrl: url.nullish(),
  challengeMode: z.enum(PKI_CHALLENGE_MODES).optional(),
  ndesAdminUrl: httpsUrl.nullish(),
  ndesUsername: text(PKI_LIMITS.usernameMax).nullish(),
  secret: z.string().min(1).max(PKI_LIMITS.secretMax).nullish(),
  estUrl: httpsUrl.nullish(),
  anchorPem: z.string().min(1).max(PKI_LIMITS.pemMax).nullish(),
  raPkcs12: z.string().min(1).max(PKI_LIMITS.raPkcs12Max).regex(/^[A-Za-z0-9+/=s]+$/).nullish(),
  raPassword: z.string().max(PKI_LIMITS.secretMax).nullish(),
}).strict();

export const connectorUpdateSchema = connectorCreateSchema.omit({ kind: true }).partial()
  .extend({ state: z.enum(['active', 'disabled']).optional() }).strict();

const templateFields = {
  label: text(PKI_LIMITS.labelMax),
  platforms: z.array(z.enum(CREDENTIAL_PLATFORMS)).min(1).max(2).optional(),
  subject: subjectSchema,
  san: sanSchema.optional(),
  keyType: z.enum(CREDENTIAL_KEY_TYPES).optional(),
  keySize: z.number().int().optional(),
  keyUsage: z.number().int().optional(),
  eku: z.array(oid).max(PKI_LIMITS.ekuMax).optional(),
  validityDays: z.number().int().min(PKI_LIMITS.validityDaysMin).max(PKI_LIMITS.validityDaysMax).optional(),
  renewBeforeDays: z.number().int().min(PKI_LIMITS.renewBeforeDaysMin).max(PKI_LIMITS.renewBeforeDaysMax).optional(),
  hardwareBound: z.boolean().optional(),
  attest: z.boolean().optional(),
  keyExtractable: z.boolean().optional(),
  allowAllAppsAccess: z.boolean().optional(),
  includeCaAnchor: z.boolean().optional(),
  extraAnchorPem: pem.nullish(),
};

export const templateCreateSchema = z.object({
  connectorId: z.string().uuid(),
  protocol: z.enum(CREDENTIAL_PROTOCOLS),
  ...templateFields,
}).strict();

export const templateUpdateSchema = z.object(templateFields).partial().strict();

export const revokeSchema = z.object({
  issuanceIds: z.array(z.string().uuid()).min(1).max(PKI_LIMITS.revokeBatchMax),
  reason: z.enum(CREDENTIAL_REVOKE_REASONS),
}).strict();

export type ConnectorCreateBody = z.infer<typeof connectorCreateSchema>;
export type ConnectorUpdateBody = z.infer<typeof connectorUpdateSchema>;
export type TemplateCreateBody = z.infer<typeof templateCreateSchema>;
export type TemplateUpdateBody = z.infer<typeof templateUpdateSchema>;
export type RevokeBody = z.infer<typeof revokeSchema>;
