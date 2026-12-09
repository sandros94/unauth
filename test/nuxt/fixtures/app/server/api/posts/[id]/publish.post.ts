import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:publish" }, { fresh: true });

  return { post: { id: getRouterParam(event, "id"), status: "published" } };
});
