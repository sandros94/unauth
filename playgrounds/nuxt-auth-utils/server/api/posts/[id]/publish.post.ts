import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:publish" });

  const post = await publishPost(getRouterParam(event, "id", { decode: true })!);
  if (post === undefined) throw notFound("This post no longer exists.");

  return { post };
});
