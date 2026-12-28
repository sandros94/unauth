import { defineHandler } from "nuxt/server";
import { isUnauthError } from "unauth/error";
import { validateRule } from "unauth/z";
import { db, GROUPS } from "../db";
import { PEOPLE } from "#shared/people";
import { requireResource, withPolicy } from "../utils/access";
import { forbidden, invalidInput, readForm, requireText } from "../utils/http";

export default defineHandler(async (event) => {
  const fields = await readForm(event);
  const { kind, expiresAt, remove } = fields;
  const id = requireText(fields.id);
  const subject = requireText(fields.subject);
  const value = requireText(fields.value);
  if (kind !== "assign" && kind !== "deny" && kind !== "exclude")
    throw invalidInput("Choose assign, deny or exclude.");
  if (remove !== undefined && typeof remove !== "boolean")
    throw invalidInput("Choose save or remove.");
  if (expiresAt !== undefined && (remove || typeof expiresAt !== "number"))
    throw invalidInput("Use a numeric expiry only when saving a rule.");

  return withPolicy(event, ({ assertAccess, catalog, at, subject: actor }) => {
    const { place } = requireResource(id);
    assertAccess("access:manage", place);
    if (!GROUPS.includes(subject) && !PEOPLE.some((name) => subject === `user:${name}`))
      throw invalidInput("Choose a demo user or group.");
    if (
      subject === actor ||
      db.prepare("SELECT 1 FROM memberships WHERE member=? AND team=?").get(actor, subject)
    )
      throw forbidden();

    if (remove) {
      const { changes } = db
        .prepare("DELETE FROM rules WHERE resource=? AND subject=? AND value=? AND kind=?")
        .run(id, subject, value, kind);
      if (!changes) throw invalidInput("No matching rule here. Check the subject, kind and value.");
    } else {
      try {
        validateRule(catalog, { kind, subject, value, place, expiresAt }, { at });
      } catch (error) {
        if (!isUnauthError(error)) throw error;
        throw invalidInput("Use a declared permission, wildcard or role and a future expiry.");
      }
      db.prepare(`INSERT INTO rules VALUES (?,?,?,?,?) ON CONFLICT(resource,subject,value,kind)
        DO UPDATE SET expiresAt=excluded.expiresAt`).run(
        id,
        subject,
        value,
        kind,
        expiresAt ?? null,
      );
    }
    return { ok: true };
  });
});
