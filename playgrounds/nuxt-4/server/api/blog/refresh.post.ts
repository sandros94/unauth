import { defineEventHandler } from "nuxt/server";
import { authz } from "#unauth/server";

export default defineEventHandler(async (event) => {
  const subject = await requireBlogUser(event);
  const grants = authz.issue(await readBlogEvidence(subject));
  await sessionUpdate(event, { grants });

  return { ok: true };
});
