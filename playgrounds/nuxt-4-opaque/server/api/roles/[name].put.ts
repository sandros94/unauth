import { createError, defineEventHandler, getRouterParam, readBody } from "nuxt/server";
import { isUnauthError } from "unauth/error";
import { BLOG, MAX_CUSTOM_ROLES, MAX_ROLE_ENTRIES } from "../../blog";
import { blogRoles } from "../../db/schema";

export default defineEventHandler(async (event) => {
  assertBlogRequest(event);
  const name = getRouterParam(event, "name")!;
  const body: { entries?: unknown } | undefined = await readBody(event);
  const entries = body?.entries;

  if (!isBlogRoleName(name) || Object.hasOwn(BLOG.roles, name))
    throw createError({ status: 422, message: "Use a new lowercase role name, not a preset." });
  if (
    !Array.isArray(entries) ||
    entries.length > MAX_ROLE_ENTRIES ||
    !entries.every((entry): entry is string => typeof entry === "string") ||
    new Set(entries).size !== entries.length
  )
    throw createError({
      status: 422,
      message: `Use at most ${MAX_ROLE_ENTRIES} distinct role entries.`,
    });

  return withBlogWrite(event, "user:manage", async (tx) => {
    const roles = await readBlogRoles(tx);
    const definitions = Object.fromEntries(roles.map((role) => [role.name, role.entries]));
    if (roles.length === MAX_CUSTOM_ROLES && !Object.hasOwn(definitions, name))
      throw createError({
        status: 422,
        message: `Edit one of the ${MAX_CUSTOM_ROLES} existing roles.`,
      });

    try {
      defineBlogCatalog({ ...definitions, [name]: entries });
    } catch (error) {
      if (!isUnauthError(error, "ERR_AUTHZ_CATALOG_INVALID")) throw error;
      throw createError({
        status: 422,
        cause: error,
        message:
          error.cause.reason === "cycle"
            ? "A role cannot refer to itself, even through another role."
            : "Check for unknown, invalid or conflicting role entries.",
      });
    }

    await tx
      .insert(blogRoles)
      .values({ name, entries })
      .onConflictDoUpdate({ target: blogRoles.name, set: { entries } });

    return { role: { name, entries } };
  });
});
