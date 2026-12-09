import { createError, defineEventHandler, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:draft" }, { fresh: true });
  const user = await requireUser(event);
  const body: { title?: unknown } | undefined = await readBody(event);

  if (typeof body?.title !== "string" || body.title.trim() === "")
    throw createError({ status: 400, message: "Give the post a title." });

  return { post: await saveDraft(event, user.name ?? user.id, body.title.trim()) };
});
