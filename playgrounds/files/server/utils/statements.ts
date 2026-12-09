import type { Statement, StatementIdentity, StatementKind } from "unauth/z";
import type { StatementsRead, StatementsScope, User } from "#unauth/server";

export function basesOf(user: User): string[] {
  return user.org === undefined ? [] : [adminPlace(user.org)];
}

export async function readStatements(
  subject: string,
  scope: StatementsScope,
): Promise<StatementsRead> {
  const params: unknown[] = [subject, Math.floor(scope.at), scope.chain];
  let where = "place = ANY($3::text[])";
  if (scope.under.length > 0) {
    params.push(
      scope.under.map(({ after }) => after),
      scope.under.map(({ before }) => before),
    );
    where = `(${where} OR EXISTS (
      SELECT 1 FROM unnest($4::text[], $5::text[]) AS range(after, before)
      WHERE place > range.after COLLATE "C" AND place < range.before COLLATE "C"))`;
  }
  if (scope.values !== undefined) {
    const { allow, deny, exclude, presets } = scope.values;
    const at = params.push(allow, deny, exclude, presets);
    where += ` AND (
      (kind = 'allow' AND value = ANY($${at - 3}::text[]))
      OR (kind = 'deny' AND value = ANY($${at - 2}::text[]))
      OR (kind = 'exclude' AND value = ANY($${at - 1}::text[]))
      OR (kind = 'assign' AND value = ANY($${at}::text[])))`;
  }
  const rows = await sql<StatementRow>(
    `WITH identifiers AS (
       SELECT $1::text AS id UNION SELECT team_id FROM memberships WHERE member = $1
     )
     SELECT kind, subject, value, place, expires_at FROM statements
     WHERE subject IN (SELECT id FROM identifiers)
       AND (expires_at IS NULL OR expires_at > $2)
       AND ${where}`,
    params,
  );
  return { statements: rows.map(statementOf) };
}

export async function placeStatement(statement: Statement, options?: { tx?: Tx }): Promise<void> {
  const { kind, subject, value, place = "/", expiresAt } = statement;
  const db = options?.tx ?? (await usePGlite());
  await db.query(
    `INSERT INTO statements (kind, subject, value, place, expires_at) VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (kind, subject, value, place) DO UPDATE SET expires_at = excluded.expires_at`,
    [kind, subject, value, place, expiresAt ?? null],
  );
}

export async function removeStatement(identity: StatementIdentity): Promise<number> {
  const { kind, subject, value, place = "/" } = identity;
  const db = await usePGlite();
  const { affectedRows = 0 } = await db.query(
    "DELETE FROM statements WHERE kind = $1 AND subject = $2 AND value = $3 AND place = $4",
    [kind, subject, value, place],
  );
  return affectedRows;
}

interface StatementRow {
  kind: StatementKind;
  subject: string;
  value: string;
  place: string;
  expires_at: number | string | null;
}

function statementOf(row: StatementRow): Statement {
  return {
    kind: row.kind,
    subject: row.subject,
    value: row.value,
    place: row.place,
    ...(row.expires_at === null ? {} : { expiresAt: Number(row.expires_at) }),
  };
}
