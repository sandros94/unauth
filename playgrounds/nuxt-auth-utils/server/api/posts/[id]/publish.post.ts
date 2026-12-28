import { createError, defineHandler, getRouterParam } from "nuxt/server";

import { withBlogAccess } from "../../../utils/access";

export default defineHandler((event) => {
  const id = getRouterParam(event, "id", { decode: true })!;

  return withBlogAccess(event, "post:publish", ({ db }) => {
    const { changes } = db.prepare("UPDATE posts SET status = 'published' WHERE id = ?").run(id);
    if (!changes) throw createError({ status: 404, message: "This post no longer exists." });

    return { id };
  });
});
