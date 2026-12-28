import { and, eq } from "drizzle-orm";
import { createError, defineEventHandler, getRouterParam } from "nuxt/server";
import { posts } from "../../../db/schema";

export default defineEventHandler(async (event) => {
  assertBlogRequest(event);
  const id = parsePostId(getRouterParam(event, "id"));

  return withBlogWrite(event, "post:publish", async (tx) => {
    const [post] = await tx
      .update(posts)
      .set({ status: "published" })
      .where(and(eq(posts.id, id), eq(posts.status, "draft")))
      .returning({ id: posts.id, status: posts.status });
    if (!post) throw createError({ status: 409, message: "This draft is no longer available." });

    return { post };
  });
});
