import { defineEventHandler } from "nuxt/server";
import { authz, sessionRequire } from "#unauth/server";
import { query, snapshot } from "../utils/storage";
import { forbidden } from "../utils/policy";

export default defineEventHandler(async (event) => {
  const { user, grants } = await sessionRequire(event);
  const { name } = user;
  const subject = `user:${name}`;
  const allowed = grants && authz.with({ subject, grants }).can("profile:read");
  if (allowed === false) forbidden();
  if (allowed) return { source: "session", name, member: user.member };
  return snapshot(
    `profile:${name}`,
    async () => {
      const member = await query<boolean | null>(
        `SELECT coalesce((SELECT to_jsonb(member) FROM people WHERE name=$1),'null'::jsonb)::text AS result`,
        [name],
      );
      const issued = authz.issue(
        {
          subject,
          rules: member === null ? [] : [{ kind: "assign", subject, value: "profile:read" }],
        },
        "profile:read",
      );
      return { grants: issued, member };
    },
    (entry) => {
      const answer = authz.with({ subject, grants: entry.grants }).can("profile:read");
      if (answer === false) forbidden();
      if (answer === undefined) return;
      return { name, member: entry.member };
    },
  );
});
