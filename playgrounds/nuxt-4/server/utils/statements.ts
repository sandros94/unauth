import { createError } from "nuxt/server";
import type { Statement } from "unauth/z";

export interface UserWithRoles {
  id: string;
  name: string;
  roles: string[];
}

export async function statementsOf(subject: string, options: { at: number }): Promise<Statement[]> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: StatementRow[];
  }>`SELECT kind, subject, value, place, expires_at FROM statements WHERE subject = ${subject} AND (expires_at IS NULL OR expires_at > ${options.at})`;
  return rows.map(toStatement);
}

export async function statementsOfEach(
  subjects: readonly string[],
  options: { at: number },
): Promise<Map<string, Statement[]>> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: StatementRow[];
  }>`SELECT kind, subject, value, place, expires_at FROM statements WHERE subject IN (SELECT value FROM json_each(${JSON.stringify(subjects)})) AND (expires_at IS NULL OR expires_at > ${options.at})`;

  const bySubject = new Map<string, Statement[]>(subjects.map((subject) => [subject, []]));
  for (const row of rows) bySubject.get(row.subject)?.push(toStatement(row));

  return bySubject;
}

export async function listRoles(subject: string, options: { at: number }): Promise<string[]> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { value: string }[];
  }>`SELECT value FROM statements WHERE subject = ${subject} AND kind = 'assign' AND place = '/' AND (expires_at IS NULL OR expires_at > ${options.at})`;
  return rows.map(({ value }) => value);
}

export async function listUsersWithRoles(): Promise<UserWithRoles[]> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { id: string; name: string | null; roles: string | null }[];
  }>`SELECT users.id, (SELECT COALESCE(name, subject) FROM identities WHERE identities.user_id = users.id ORDER BY linked_at LIMIT 1) AS name, (SELECT GROUP_CONCAT(value) FROM statements WHERE statements.subject = users.id AND kind = 'assign' AND place = '/') AS roles FROM users ORDER BY created_at`;
  return rows.map((row) => ({
    id: row.id,
    name: row.name ?? row.id,
    roles: row.roles ? row.roles.split(",") : [],
  }));
}

export function replaceRole(statement: Statement): Promise<void> {
  const place = statement.place ?? "/";
  return inTransaction(({ read, write }) => {
    if (read("SELECT id FROM users WHERE id = ?", statement.subject).length === 0) {
      throw createError({ status: 404, message: "This user no longer exists." });
    }
    write(
      "DELETE FROM statements WHERE kind = 'assign' AND subject = ? AND place = ?",
      statement.subject,
      place,
    );
    write(
      "INSERT INTO statements (kind, subject, value, place, expires_at) VALUES ('assign', ?, ?, ?, ?)",
      statement.subject,
      statement.value,
      place,
      statement.expiresAt ?? null,
    );
  });
}

interface StatementRow {
  kind: Statement["kind"];
  subject: string;
  value: string;
  place: string;
  expires_at: number | null;
}

function toStatement(row: StatementRow): Statement {
  return {
    kind: row.kind,
    subject: row.subject,
    value: row.value,
    place: row.place,
    ...(row.expires_at === null ? {} : { expiresAt: row.expires_at }),
  };
}
