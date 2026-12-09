import { type RequestEvent, createError } from "nuxt/server";
import { and, eq, sql } from "drizzle-orm";
import type { Statement, StatementKind, StoredRole } from "unauth/z";
import type { StatementsRead, StatementsScope } from "#unauth/server";
import { catalog } from "#unauth/catalog";
import { roles, statements } from "../db/schema";

export interface UserWithRoles {
  id: string;
  name: string;
  roles: string[];
}

export async function readStatements(
  event: RequestEvent,
  subject: string,
  scope: StatementsScope,
): Promise<StatementsRead> {
  const places =
    scope.for === "question" ? sql`AND place = ANY(${sql.param(scope.chain)}::text[])` : sql``;
  const { rows } = await useDB(event).execute<ReadRow>(sql`
    WITH RECURSIVE held AS (
      SELECT kind, subject, value, place, expires_at FROM statements
      WHERE subject = ${subject} ${places}
        AND (expires_at IS NULL OR expires_at > ${Math.floor(scope.at)})
        ${valuesFilter(scope)}
    ), reached (name, entries) AS (
      SELECT roles.name, roles.entries FROM roles
      JOIN held ON held.kind = 'assign' AND held.value = roles.name
      UNION
      SELECT roles.name, roles.entries FROM reached
      CROSS JOIN LATERAL unnest(reached.entries) AS entry
      JOIN roles ON roles.name = ltrim(entry, '-')
    )
    SELECT kind, subject, value, place, expires_at::float8 AS expires_at, NULL::text[] AS entries FROM held
    UNION ALL
    SELECT NULL, NULL, name, NULL, NULL, entries FROM reached
  `);
  const read: { statements: Statement[]; roles: StoredRole[] } = { statements: [], roles: [] };
  for (const row of rows) {
    if (row.entries !== null) {
      read.roles.push({ name: row.value, entries: row.entries });
      continue;
    }
    read.statements.push({
      kind: row.kind,
      subject: row.subject,
      value: row.value,
      place: row.place,
      ...(row.expires_at === null ? {} : { expiresAt: row.expires_at }),
    });
  }
  return read;
}

export async function listUsersWithRoles(event: RequestEvent): Promise<UserWithRoles[]> {
  const rows = await useDB(event).query.users.findMany({
    columns: { id: true },
    orderBy: { createdAt: "asc" },
    with: {
      identities: {
        columns: { name: true, subject: true },
        orderBy: { linkedAt: "asc" },
        limit: 1,
      },
      statements: { columns: { value: true }, where: { kind: "assign", place: "/" } },
    },
  });
  return rows.map((row) => ({
    id: row.id,
    name: row.identities[0]?.name ?? row.identities[0]?.subject ?? row.id,
    roles: row.statements.map(({ value }) => value),
  }));
}

export async function replaceRole(event: RequestEvent, statement: Statement): Promise<void> {
  await useDB(event).transaction(async (tx) => {
    if (
      !(await tx.query.users.findFirst({ where: { id: statement.subject }, columns: { id: true } }))
    )
      throw createError({ status: 404, message: "This user no longer exists." });
    const place = statement.place ?? "/";
    await tx
      .delete(statements)
      .where(
        and(
          eq(statements.kind, "assign"),
          eq(statements.subject, statement.subject),
          eq(statements.place, place),
        ),
      );
    await tx.insert(statements).values({
      kind: "assign",
      subject: statement.subject,
      value: statement.value,
      place,
      expiresAt: statement.expiresAt ?? null,
    });
  });
}

export async function storedRoles(event: RequestEvent, name?: string): Promise<StoredRole[]> {
  return useDB(event).query.roles.findMany({
    columns: { name: true, entries: true },
    orderBy: { name: "asc" },
    ...(name === undefined ? {} : { where: { name } }),
  });
}

export async function saveRole(event: RequestEvent, role: StoredRole): Promise<void> {
  const entries = [...role.entries];
  await useDB(event)
    .insert(roles)
    .values({ name: role.name, entries })
    .onConflictDoUpdate({ target: roles.name, set: { entries } });
}

type ReadRow =
  | {
      kind: StatementKind;
      subject: string;
      value: string;
      place: string;
      expires_at: number | null;
      entries: null;
    }
  | { kind: null; subject: null; value: string; place: null; expires_at: null; entries: string[] };

function valuesFilter({ values }: StatementsScope) {
  if (values === undefined) return sql``;
  const presets = Object.keys(catalog.data.presets ?? {});
  return sql`AND (
    (kind = 'allow' AND value = ANY(${sql.param(values.allow)}::text[]))
    OR (kind = 'deny' AND value = ANY(${sql.param(values.deny)}::text[]))
    OR (kind = 'exclude' AND value = ANY(${sql.param(values.exclude)}::text[]))
    OR (kind = 'assign' AND (value = ANY(${sql.param(values.presets)}::text[]) OR NOT value = ANY(${sql.param(presets)}::text[])))
  )`;
}
