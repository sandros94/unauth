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
  return rows.map((row) => ({
    kind: row.kind,
    subject: row.subject,
    value: row.value,
    place: row.place,
    ...(row.expires_at === null ? {} : { expiresAt: row.expires_at }),
  }));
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
    rows: { id: string; name: string; roles: string | null }[];
  }>`SELECT people.id, people.name, (SELECT GROUP_CONCAT(value) FROM statements WHERE statements.subject = people.id AND kind = 'assign' AND place = '/') AS roles FROM people ORDER BY people.rowid`;
  return rows.map((row) => ({
    id: row.id,
    name: row.name,
    roles: row.roles ? row.roles.split(",") : [],
  }));
}

export function replaceRole(subject: string, role: string): Promise<boolean> {
  return inTransaction(({ read, write }) => {
    if (read("SELECT id FROM people WHERE id = ?", subject).length === 0) return false;
    write("DELETE FROM statements WHERE kind = 'assign' AND subject = ? AND place = '/'", subject);
    write(
      "INSERT INTO statements (kind, subject, value, place) VALUES ('assign', ?, ?, '/')",
      subject,
      role,
    );
    return true;
  });
}

interface StatementRow {
  kind: Statement["kind"];
  subject: string;
  value: string;
  place: string;
  expires_at: number | null;
}
