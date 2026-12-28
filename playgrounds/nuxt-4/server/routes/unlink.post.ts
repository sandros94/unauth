import { createError, defineEventHandler, readBody } from "nuxt/server";

import { sessionRequire } from "#unauth/server";

export default defineEventHandler(async (event) => {
  const { user } = await sessionRequire(event);
  const body: { provider?: unknown; subject?: unknown } | undefined = await readBody(event);

  if (typeof body?.provider !== "string" || typeof body.subject !== "string")
    throw createError({ statusCode: 400, message: "provider and subject required" });

  const userId = user.id;
  await unlinkIdentity(userId, { provider: body.provider, subject: body.subject });

  return { identities: await listIdentities(userId) };
});
