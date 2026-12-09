import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:read" });

  return { posts: await listPosts(event) };
});
