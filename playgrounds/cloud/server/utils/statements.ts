import type { Statement, StatementKind, StoredRole } from "unauth/z";
import type { StatementsRead, StatementsScope } from "#unauth/server";
import { catalog } from "#unauth/catalog";

export async function readSubjectStatements(
  subject: string,
  scope: StatementsScope,
): Promise<StatementsRead> {
  const params: SqlParam[] = [subject, subject, scope.at];
  const where: string[] = [];
  if (scope.for === "question") {
    where.push("place IN (SELECT value FROM json_each(?))");
    params.push(JSON.stringify(scope.chain));
  }
  if (scope.values !== undefined) {
    where.push(`(
      (kind = 'deny' AND value IN (SELECT value FROM json_each(?, '$.deny')))
      OR (kind = 'exclude' AND value IN (SELECT value FROM json_each(?, '$.exclude')))
      OR (kind = 'allow' AND value IN (SELECT value FROM json_each(?, '$.allow')))
      OR (kind = 'assign' AND (
        value IN (SELECT value FROM json_each(?, '$.presets'))
        OR value NOT IN (SELECT value FROM json_each(?))
      ))
    )`);
    const values = JSON.stringify(scope.values);
    params.push(values, values, values, values, JSON.stringify(presetNames));
  }
  const rows = (await useSqlite())
    .prepare(
      `WITH RECURSIVE identifiers(id) AS (
         SELECT ? UNION SELECT group_id FROM memberships WHERE member = ?
       ),
       found AS (
         SELECT kind, subject, value, place, expires_at FROM statements
         WHERE subject IN (SELECT id FROM identifiers)
           AND (expires_at IS NULL OR expires_at > ?)
           ${where.map((condition) => `AND ${condition}`).join(" ")}
       ),
       named(name) AS (
         SELECT value FROM found WHERE kind = 'assign'
         UNION
         SELECT CASE WHEN substr(entry.value, 1, 1) = '-' THEN substr(entry.value, 2) ELSE entry.value END
         FROM roles JOIN named ON roles.name = named.name, json_each(roles.entries) AS entry
       )
       SELECT kind, subject, value, place, expires_at, NULL AS entries FROM found
       UNION ALL
       SELECT NULL, NULL, name, NULL, NULL, entries FROM roles WHERE name IN (SELECT name FROM named)`,
    )
    .all(...params);

  const read: { statements: Statement[]; roles: StoredRole[] } = { statements: [], roles: [] };
  for (const { kind, subject: holder, value, place, expires_at: expiresAt, entries } of rows) {
    if (typeof value !== "string") throw new Error("A stored statement or role has no value.");

    if (kind === null) {
      if (typeof entries !== "string") throw new Error(`The stored role ${value} has no entries.`);
      read.roles.push({ name: value, entries: parseStringArray(entries) });
      continue;
    }

    if (
      typeof kind !== "string" ||
      !isStatementKind(kind) ||
      typeof holder !== "string" ||
      typeof place !== "string" ||
      (expiresAt !== null && typeof expiresAt !== "number")
    ) {
      throw new Error(`The stored statement on ${value} is malformed.`);
    }
    read.statements.push({
      kind,
      subject: holder,
      value,
      place,
      ...(expiresAt === null ? {} : { expiresAt }),
    });
  }

  return read;
}

export async function readStoredRoles(name?: string): Promise<StoredRole[]> {
  const db = await useDB();
  const { rows } = await (name === undefined
    ? db.sql<{ rows: RoleRow[] }>`SELECT name, entries FROM roles ORDER BY name`
    : db.sql<{ rows: RoleRow[] }>`SELECT name, entries FROM roles WHERE name = ${name}`);
  return rows.map((row) => ({ name: row.name, entries: parseStringArray(row.entries) }));
}

export function isStatementKind(value: string): value is StatementKind {
  return KINDS.some((kind) => kind === value);
}

const presetNames: readonly string[] = Object.keys(catalog.data.presets ?? {});

interface RoleRow {
  name: string;
  entries: string;
}

const KINDS: readonly StatementKind[] = ["allow", "assign", "deny", "exclude"];
