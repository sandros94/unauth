import { createError, defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { subject, role, offset, size } = await requireBlogRead(event, "user:list");
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{ rows: { id: string; name: string | null; role: string }[] }>`
    SELECT member.user_id AS id, member.role, (
      SELECT substr(COALESCE(name, CASE WHEN provider = 'password' THEN subject END), 1, 80)
      FROM identities WHERE user_id = member.user_id ORDER BY linked_at LIMIT 1
    ) AS name
    FROM blog_roles member
    WHERE EXISTS (SELECT 1 FROM blog_roles WHERE user_id = ${subject} AND role = ${role})
    ORDER BY member.rowid LIMIT ${size + 1} OFFSET ${offset}`;
  if (!rows.length) throw createError({ status: 403, message: "Refresh your blog access." });

  return { users: rows.slice(0, size), more: rows.length > size };
});
