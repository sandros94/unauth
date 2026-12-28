import { type Permission, type Rule, defineCatalog, read, validateRule } from "unauth/z";

import type { Database } from "../../application/db.ts";
import { forbidden } from "../../application/http.ts";

export const POST_PERMISSIONS = ["post:read", "post:draft", "post:publish"] as const;
const catalog = defineCatalog({
  permissions: [...POST_PERMISSIONS, "access:manage"],
  places: false,
});
export const auth = read(catalog);

export function grantsOf(db: Database, subject: string) {
  const question = auth.related(POST_PERMISSIONS);
  return auth.issue(
    { subject, rules: assignments(db, subject, question.values) },
    POST_PERMISSIONS,
  );
}

export function assertAllowedNow(db: Database, subject: string, permission: Permission): void {
  const question = auth.related(permission);
  const rules = assignments(db, subject, question.values);
  if (!auth.with({ subject, rules }).can(question)) throw forbidden();
}

export function assign(db: Database, subject: string, value: string): void {
  validateRule(catalog, { kind: "assign", subject, value });
  db.prepare("INSERT INTO assignments (subject, value) VALUES (?, ?) ON CONFLICT DO NOTHING").run(
    subject,
    value,
  );
}

function assignments(db: Database, subject: string, values: readonly string[]): Rule[] {
  return db
    .prepare(`SELECT value FROM assignments
      WHERE subject = ? AND value IN (SELECT value FROM json_each(?))`)
    .all(subject, JSON.stringify(values))
    .map(({ value }) => {
      if (typeof value !== "string") throw new Error("Invalid assignment.");
      return { kind: "assign", subject, value };
    });
}
