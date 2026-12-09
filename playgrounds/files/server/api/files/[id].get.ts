import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const { file } = await openFile(event, "file:read");

  return file;
});
