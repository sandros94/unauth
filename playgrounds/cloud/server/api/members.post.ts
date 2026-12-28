import { defineHandler } from "nuxt/server";
import { db, GROUPS } from "../db";
import { PEOPLE } from "#shared/people";
import { requireResource, withPolicy } from "../utils/access";
import { forbidden, invalidInput, readForm, requireText } from "../utils/http";

export default defineHandler(async (event) => {
  const fields = await readForm(event);
  const member = requireText(fields.member);
  const group = requireText(fields.group);
  if (typeof fields.remove !== "boolean") throw invalidInput("Choose add or remove.");

  return withPolicy(event, ({ assertAccess, name }) => {
    assertAccess("access:manage", requireResource("acme").place);
    if (member === name) throw forbidden();
    if (!GROUPS.includes(group) || !PEOPLE.includes(member))
      throw invalidInput("Choose a demo user and an Acme group.");

    const statement = fields.remove
      ? "DELETE FROM memberships WHERE member=? AND team=?"
      : "INSERT INTO memberships VALUES (?,?) ON CONFLICT DO NOTHING";
    db.prepare(statement).run(`user:${member}`, group);
    return { ok: true };
  });
});
