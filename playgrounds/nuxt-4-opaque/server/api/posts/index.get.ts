import { defineEventHandler, getQuery } from "nuxt/server";

export default defineEventHandler(async (event) => {
  assertBlogRequest(event);
  await requireBlogAccess(event, "post:read");

  return { posts: await readPosts(getQuery(event).before) };
});
