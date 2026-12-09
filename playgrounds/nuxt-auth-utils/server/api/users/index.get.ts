import { defineEventHandler } from "nuxt/server";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "user:list" });

  return { users: await listUsersWithRoles(), roles: Object.keys(catalog.data.presets ?? {}) };
});
