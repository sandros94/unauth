import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:publish" });
  const user = await requireUser(event);

  const post = await publishPost(getRouterParam(event, "id", { decode: true })!);
  await announcePublished(post, { except: user.id });

  return { post };
});
