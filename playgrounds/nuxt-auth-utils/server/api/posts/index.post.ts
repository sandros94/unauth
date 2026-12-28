import { createError, defineHandler, readBody } from "nuxt/server";

import { withBlogAccess } from "../../utils/access";

export default defineHandler(async (event) => {
  const body = await readBody<{ title?: unknown }>(event);
  const title = typeof body?.title === "string" ? body.title.trim() : "";
  if (!title || title.length > 200) {
    throw createError({ status: 400, message: "Enter a title of 1 to 200 characters." });
  }

  return withBlogAccess(event, "post:draft", ({ db, user }) => {
    const id = crypto.randomUUID();
    db.prepare("INSERT INTO posts (id, title, author) VALUES (?, ?, ?)").run(id, title, user.name);

    return { id };
  });
});
