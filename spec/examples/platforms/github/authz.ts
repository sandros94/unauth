import type { H3Event } from "h3";
import { type PlaceKey, type Reader, read, validateGrants } from "unauth/z";

import { canNow } from "../../application/access.ts";
import type { Database } from "../../application/db.ts";
import { forbidden } from "../../application/http.ts";
import { insertRule, rulesForIssue } from "../../storage/statements.ts";
import { type CATALOG, EDITOR, type Permission, catalog } from "./catalog.ts";

type Assignment = keyof typeof CATALOG.roles | Permission;

export function assertAllowed(
  db: Database,
  subject: string,
  permission: Permission,
  place: PlaceKey,
) {
  if (!canNow(db, catalog, { subject, permission, place })) throw forbidden("Not allowed.");
}

// Each account or group has one role at a given place. Deleting it leaves other sources intact.
export function setAssignment(
  db: Database,
  subject: string,
  place: PlaceKey,
  value: Assignment | null,
) {
  db.prepare("DELETE FROM rules WHERE kind = 'assign' AND subject = ? AND place = ?").run(
    subject,
    place,
  );
  if (value)
    insertRule(db, catalog, { kind: "assign", subject, place, value }, { at: Date.now() / 1000 });
}

export function editorControls(db: Database, event: H3Event, subject: string, target: PlaceKey) {
  const auth: Reader<typeof catalog, Permission> = read(catalog);

  // A role change can make a previously omitted assignment relevant even within coverage.
  const row = db
    .prepare("SELECT grants FROM sessions WHERE hash = ? AND subject = ? AND editorCatalog = ?")
    .get(event.context.bearerHash ?? null, subject, JSON.stringify(catalog));
  if (typeof row?.grants === "string") {
    const grants: unknown = JSON.parse(row.grants);
    validateGrants(grants);
    const [label, push] = auth.with({ subject, grants }).can(EDITOR, target);
    if (label !== undefined && push !== undefined) return { label, push };
  }

  const grants = issueEditorGrants(db, event, subject, target);
  const [label, push] = auth.with({ subject, grants }).can(EDITOR, target);

  return { label, push };
}

export function issueEditorGrants(db: Database, event: H3Event, subject: string, target: PlaceKey) {
  const rules = rulesForIssue(db, catalog, { subject, permissions: EDITOR, place: target });
  const grants = read(catalog).issue({ subject, rules }, [{ permissions: EDITOR, target }]);
  db.prepare(
    "UPDATE sessions SET grants = ?, editorCatalog = ? WHERE hash = ? AND subject = ?",
  ).run(JSON.stringify(grants), JSON.stringify(catalog), event.context.bearerHash ?? null, subject);

  return grants;
}
