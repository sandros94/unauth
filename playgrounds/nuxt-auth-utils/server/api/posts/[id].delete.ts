import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "post:publish" }, { fresh: true });

  const isRemoved = await removePost(getRouterParam(event, "id", { decode: true })!);
  if (!isRemoved) throw notFound("This post no longer exists.");
});
