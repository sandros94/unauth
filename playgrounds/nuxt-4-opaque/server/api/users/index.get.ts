import { defineEventHandler } from "nuxt/server";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "user:list" });

  const [users, stored] = await Promise.all([listUsersWithRoles(event), storedRoles(event)]);

  return {
    users,
    roles: [...Object.keys(catalog.data.presets ?? {}), ...stored.map((role) => role.name)],
  };
});
