import { createError, defineEventHandler, readBody } from "nuxt/server";

import { sessionRequire } from "#unauth/server";

export default defineEventHandler(async (event) => {
  const { user } = await sessionRequire(event);
  const type = event.req.headers.get("content-type")?.split(";")[0];
  if (type?.trim().toLowerCase() !== "application/json") {
    throw createError({ statusCode: 415, message: "Send a JSON draft" });
  }

  const body: { text?: unknown } | undefined = await readBody(event);
  const text = body?.text;
  if (typeof text !== "string" || !text.trim() || text.length > 2000) {
    throw createError({ statusCode: 400, message: "Enter a draft of up to 2,000 characters" });
  }

  // Only a current account can create a draft, even if an old sealed session still opens.
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{ rows: { id: string }[] }>`
    INSERT INTO drafts (id, author, text)
    SELECT ${crypto.randomUUID()}, id, ${text} FROM users WHERE id = ${user.id}
    RETURNING id`;
  if (!rows[0]) throw createError({ statusCode: 401, message: "Sign in again" });
  return rows[0];
});
