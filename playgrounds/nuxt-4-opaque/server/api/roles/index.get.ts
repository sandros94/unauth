import { defineEventHandler } from "nuxt/server";
import { BLOG, MAX_CUSTOM_ROLES, MAX_ROLE_ENTRIES } from "../../blog";

export default defineEventHandler(async (event) => {
  assertBlogRequest(event);
  const { can } = await requireBlogAccess(event, "user:list");
  const roles = await readBlogRoles(db);

  return {
    roles,
    options: can("user:manage")
      ? {
          presets: Object.keys(BLOG.roles),
          permissions: BLOG.permissions,
          maxRoles: MAX_CUSTOM_ROLES,
          maxEntries: MAX_ROLE_ENTRIES,
        }
      : undefined,
  };
});
