import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:draft" });
  const user = await requireUser(event);
  const { title } = await readFields(event, ["title"]);

  return { post: await saveDraft(user.name, title.trim()) };
});
