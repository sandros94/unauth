import { createError, defineEventHandler, getRouterParam, readBody } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { subject, role } = await requireBlogWrite(event, "user:manage");
  const id = getRouterParam(event, "id")!;
  if (id === subject) throw createError({ status: 403, message: "Choose another account." });

  const body: { role?: unknown } | undefined = await readBody(event);
  const next = body?.role;
  if (typeof next !== "string" || !Object.hasOwn(BLOG_CATALOG.roles, next)) {
    throw createError({ status: 400, message: "Choose a blog role." });
  }

  const db = await useAccountDatabase();
  const { rows } = await db.sql<{ rows: { id: string; role: string }[] }>`
    UPDATE blog_roles SET role = ${next} WHERE user_id = ${id}
      AND EXISTS (SELECT 1 FROM blog_roles WHERE user_id = ${subject} AND role = ${role})
    RETURNING user_id AS id, role`;
  if (!rows[0]) throw createError({ status: 404, message: "Account unavailable." });

  return rows[0];
});
