import { createError, defineEventHandler, getQuery } from "nuxt/server";

export default defineEventHandler(async (event) => {
  assertBlogRequest(event);
  const { can } = await requireBlogAccess(event, "user:list");
  const { after } = getQuery(event);
  if (after !== undefined && (typeof after !== "string" || !/^[a-f0-9-]{36}$/.test(after)))
    throw createError({ status: 400, message: "Use a valid account ID." });

  const rows = await db.query.users.findMany({
    columns: { id: true, role: true },
    ...(after === undefined ? {} : { where: { id: { gt: after } } }),
    orderBy: { id: "asc" },
    limit: 20,
    with: {
      identities: {
        columns: { name: true, subject: true, provider: true },
        orderBy: { linkedAt: "asc" },
        limit: 1,
      },
    },
  });

  const users = rows.map(({ id, role, identities }) => {
    const identity = identities[0];
    const name = identity?.provider === "password" ? identity.subject : (identity?.name ?? id);
    return { id, name, role };
  });

  return { users, canManage: can("user:manage") };
});
