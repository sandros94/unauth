import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "user:list" });

  return { roles: await storedRoles(event) };
});
