import { db } from './index';
import { logger } from '../utils/logger';

// =============================================================================
// Can the runtime role read the outbox of apple-edge directly? (INT-B1-R9, decision B of 19/10/2026, the rest noted
// by lot D-1910; lot FIX, FIX-6.)
// Since migration 20261019120300_outbox_definer_reads, the runtime role reads apple_edge.outbox only through the
// SECURITY DEFINER functions edge_outbox_*, guarded by the signed context; the grantee of apple_edge_outbox_reader is
// the owner role (EDGE_OUTBOX_READER_GRANTEE = obligarth_owner, then `apple-edge migrate up`, whose migration revokes
// the reader role from any other member). An instance whose apple-edge was migrated with the former grantee (the
// runtime role obligarth) keeps the runtime role a member of the reader role: from the context of any tenant (an SQL
// injection in a request) the outbox of every tenant is readable, whatever the row level security of the brain.
// This check finds it:
//   - the reader role exists and the runtime role can take it on (pg_has_role USAGE or SET), directly or through the
//     reader role of the brain (obligarth_reader, which the runtime role can always take on);
//   - or the runtime role (or obligarth_reader) holds a privilege SELECT or UPDATE on apple_edge.outbox, on the table
//     or on one of its columns (the table may not exist yet; looked up in the catalogs, not with to_regclass, which
//     needs USAGE on the schema apple_edge that the runtime role does not have).
// NOT blocking (a warning, never a finding of the boot guard): an instance between two migrations of apple-edge
// must keep starting. db/bootGuard.ts reads it at start and logs it; the ops module raises or resolves the platform
// alert outbox.reader_membership at start (boot task) and on every run of ops.watch; GET /api/admin/ops/status
// shows it. rls_audit() is deliberately left unchanged (no migration redefines it for this).
// =============================================================================

export const OUTBOX_READER_ROLE = 'apple_edge_outbox_reader';

export interface OutboxReaderExposure {
  /** The role apple_edge_outbox_reader exists (apple-edge migrated at least once). */
  readerRole: boolean;
  /** apple_edge.outbox exists. */
  outboxPresent: boolean;
  /** The runtime role can take on the reader role (USAGE or SET), itself. */
  member: boolean;
  /** … or through obligarth_reader. */
  memberViaReader: boolean;
  /** The runtime role (or obligarth_reader) can read apple_edge.outbox (table or column privilege). */
  canSelect: boolean;
  /** The runtime role (or obligarth_reader) can update apple_edge.outbox (table or column privilege). */
  canUpdate: boolean;
  /** Any of the above: the outbox of every tenant is readable by the runtime role. */
  exposed: boolean;
  checkedAt: Date;
}

// Catalogs only: no row of the outbox is read. pg_has_role / has_any_column_privilege take oids (a role or a table
// that does not exist gives NULL through the outer joins, hence the COALESCE). No question mark (knex.raw).
const EXPOSURE_SQL = String.raw`
SELECT r.oid IS NOT NULL AS reader_role,
       t.oid IS NOT NULL AS outbox_present,
       COALESCE(pg_catalog.pg_has_role(current_user, r.oid, 'USAGE') OR pg_catalog.pg_has_role(current_user, r.oid, 'SET'), false) AS member,
       COALESCE(pg_catalog.pg_has_role(rr.oid, r.oid, 'USAGE') OR pg_catalog.pg_has_role(rr.oid, r.oid, 'SET'), false) AS member_via_reader,
       COALESCE(pg_catalog.has_any_column_privilege(current_user, t.oid, 'SELECT')
                OR pg_catalog.has_any_column_privilege(rr.oid, t.oid, 'SELECT'), false) AS can_select,
       COALESCE(pg_catalog.has_any_column_privilege(current_user, t.oid, 'UPDATE')
                OR pg_catalog.has_any_column_privilege(rr.oid, t.oid, 'UPDATE'), false) AS can_update
  FROM (SELECT 1) AS one
  LEFT JOIN pg_catalog.pg_roles r ON r.rolname = 'apple_edge_outbox_reader'
  LEFT JOIN pg_catalog.pg_roles rr ON rr.rolname = 'obligarth_reader'
  LEFT JOIN (SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'apple_edge' AND c.relname = 'outbox' AND c.relkind IN ('r', 'p')) t ON true`;

/** Reads the exposure in the caller's database context (catalogs only; any context). */
export async function readOutboxReaderExposure(): Promise<OutboxReaderExposure> {
  const res = await db.raw(EXPOSURE_SQL) as { rows: Array<{
    reader_role: boolean; outbox_present: boolean; member: boolean; member_via_reader: boolean; can_select: boolean; can_update: boolean;
  }> };
  const row = res.rows[0];
  const e = {
    readerRole: row?.reader_role === true,
    outboxPresent: row?.outbox_present === true,
    member: row?.member === true,
    memberViaReader: row?.member_via_reader === true,
    canSelect: row?.can_select === true,
    canUpdate: row?.can_update === true,
  };
  return { ...e, exposed: e.member || e.memberViaReader || e.canSelect || e.canUpdate, checkedAt: new Date() };
}

/** The last exposure read in this process (boot guard, ops.watch), null before the first read. */
let last: OutboxReaderExposure | null = null;

export function lastOutboxReaderExposure(): OutboxReaderExposure | null {
  return last;
}

/** Keeps the exposure read; logs a warning when it is exposed (at start: always; later: on a change only, with
 *  `quietWhenUnchanged`), and once when it is no longer. */
export function recordOutboxReaderExposure(e: OutboxReaderExposure, { quietWhenUnchanged = false } = {}): void {
  const before = last;
  last = e;
  if (e.exposed) {
    if (quietWhenUnchanged && before?.exposed) return;
    logger.warn({
      check: 'outbox.reader_membership', member: e.member, memberViaReader: e.memberViaReader, canSelect: e.canSelect, canUpdate: e.canUpdate,
    }, 'The runtime role can read the apple-edge outbox of every tenant (member of apple_edge_outbox_reader, or a direct privilege ' +
      'on apple_edge.outbox): set EDGE_OUTBOX_READER_GRANTEE=obligarth_owner for apple-edge, then run apple-edge migrate up ' +
      '(its migration revokes the reader role from any other member); revoke any direct privilege on apple_edge.outbox.');
  } else if (before?.exposed) {
    logger.info({ check: 'outbox.reader_membership' }, 'The runtime role can no longer read the apple-edge outbox directly.');
  }
}

/** Tests only. */
export function resetOutboxReaderExposureForTests(): void {
  last = null;
}
