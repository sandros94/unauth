import { createError, defineEventHandler, readBody } from "nuxt/server";
import { posts } from "../../db/schema";

export default defineEventHandler(async (event) => {
  assertBlogRequest(event);
  const body: { title?: unknown } | undefined = await readBody(event);
  const title = typeof body?.title === "string" ? body.title.trim() : "";
  if (!title || title.length > 200 || title.includes("\0"))
    throw createError({ status: 400, message: "Use a title of 1 to 200 characters." });

  return withBlogWrite(event, "post:draft", async (tx, subject) => {
    const [post] = await tx.insert(posts).values({ author: subject, title }).returning(POST_FIELDS);

    return { post };
  });
});
