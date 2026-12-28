import { type Permission, defineCatalog, read } from "unauth/z";

import { canNow } from "../../application/access.ts";
import type { Database } from "../../application/db.ts";
import { forbidden } from "../../application/http.ts";
import { insertRule, rulesForIssue } from "../../storage/statements.ts";

export const POST_PERMISSIONS = ["post:read", "post:draft", "post:publish"] as const;
const catalog = defineCatalog({
  permissions: [...POST_PERMISSIONS, "access:manage"],
  places: false,
});
export const auth = read(catalog);

export function grantsOf(db: Database, subject: string) {
  const rules = rulesForIssue(db, catalog, { subject, permissions: POST_PERMISSIONS });
  return auth.issue({ subject, rules }, POST_PERMISSIONS);
}

export function assertAllowedNow(db: Database, subject: string, permission: Permission): void {
  if (!canNow(db, catalog, { subject, permission })) throw forbidden();
}

export function assign(db: Database, subject: string, value: string): void {
  const exists = db.prepare("SELECT 1 FROM rules WHERE subject = ? AND value = ?");
  if (!exists.get(subject, value)) {
    insertRule(db, catalog, { kind: "assign", subject, value }, { at: Date.now() / 1000 });
  }
}
