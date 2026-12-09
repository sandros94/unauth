import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");

  await authorize(event, { permission: "role:manage" });

  return readStoredRoles();
});
