import { createError, defineEventHandler, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { draft, canShare, subject, db } = await requireDraft(event);
  if (!canShare) throw createError({ statusCode: 403, message: "Only the author can share" });

  const body: { reviewer?: unknown } | undefined = await readBody(event);
  const reviewer = body?.reviewer;
  if (reviewer !== null && (typeof reviewer !== "string" || !reviewer || reviewer === subject)) {
    throw createError({ statusCode: 400, message: "Choose another user or stop sharing" });
  }

  // Authorship is immutable. Recheck it and the recipient in the write itself.
  const { rows } = await db.sql<{ rows: { id: string }[] }>`
    UPDATE drafts SET reviewer = ${reviewer}
    WHERE id = ${draft.id} AND author = ${subject}
      AND (${reviewer} IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ${reviewer}))
    RETURNING id`;
  if (!rows[0]) throw createError({ statusCode: 404, message: "Draft or reviewer not found" });
  return { shared: reviewer !== null };
});
