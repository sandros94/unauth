import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  assertBlogRequest(event);
  const { can } = await requireBlogAccess(event);
  const [canRead, canDraft, canPublish, canList] = can([
    "post:read",
    "post:draft",
    "post:publish",
    "user:list",
  ]);

  return { posts: canRead ? await readPosts() : undefined, canDraft, canPublish, canList };
});
