import { createError, defineHandler, getRouterParam, readBody } from "nuxt/server";

import { catalog } from "#unauth/catalog";

import { withBlogAccess } from "../../../utils/access";

export default defineHandler(async (event) => {
  const id = getRouterParam(event, "id", { decode: true })!;
  const { role } = (await readBody<{ role?: unknown }>(event)) ?? {};
  if (typeof role !== "string" || !Object.hasOwn(catalog.roles, role)) {
    throw createError({ status: 422, message: "Choose one of the blog roles." });
  }

  return withBlogAccess(event, "user:manage", ({ db }) => {
    const { changes } = db
      .prepare("UPDATE statements SET role = ? WHERE subject = ?")
      .run(role, id);
    if (!changes) throw createError({ status: 404, message: "This user no longer exists." });

    return { id, role };
  });
});
