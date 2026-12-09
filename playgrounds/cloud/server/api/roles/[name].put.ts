import { defineEventHandler, getRouterParam, readBody } from "nuxt/server";
import { assertRole } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  const name = getRouterParam(event, "name", { decode: true }) ?? "";
  const body: { entries?: unknown } | undefined = await readBody(event);

  await authorize(event, { permission: "role:manage" }, { fresh: true });
  if (Object.hasOwn(catalog.data.presets ?? {}, name)) {
    throw unprocessable("A custom role can't take the name of a preset.");
  }

  const candidate = { name, entries: body?.entries };
  const roles = await readStoredRoles();
  const role = await withUnauthErrors(() => {
    assertRole(catalog, candidate, { roles });
    return candidate;
  });

  const entries = JSON.stringify(role.entries);
  const db = await useDB();
  await db.sql`INSERT INTO roles (name, entries) VALUES (${role.name}, ${entries}) ON CONFLICT (name) DO UPDATE SET entries = excluded.entries`;

  return role;
});
