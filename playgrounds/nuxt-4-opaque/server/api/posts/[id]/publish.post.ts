import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:publish" }, { fresh: true });

  return { post: await publishPost(event, getRouterParam(event, "id", { decode: true })!) };
});
