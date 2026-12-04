import { payloadRefsOf, type JsonValue } from '@obligarth/shared';

// =============================================================================
// The references between the payloads of a policy version (lot P0-2, tranche
// T8; {"$payloadRef": "<item id>"}): what a contribution carries of the items
// its value references (shared payloadRefsOf finds them in a value). Pure and
// without any other module of the server: the compilation reads it as the
// contributions do.
// =============================================================================

/** An item of the version a value references, delivered with it (the payload the reference names). */
export interface PayloadCompanion {
  /** The id of the referenced item (lower case), the value of the markers naming it. */
  ref: string;
  type: string;
  values: Record<string, JsonValue>;
}

export { payloadRefsOf };
