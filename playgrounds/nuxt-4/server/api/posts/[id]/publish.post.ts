import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:publish" });

  return { post: await publishPost(getRouterParam(event, "id", { decode: true })!) };
});
