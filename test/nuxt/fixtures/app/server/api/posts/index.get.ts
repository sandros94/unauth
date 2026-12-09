import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:read" });

  return { posts: [{ id: "1", title: "Hello", status: "draft" }] };
});
