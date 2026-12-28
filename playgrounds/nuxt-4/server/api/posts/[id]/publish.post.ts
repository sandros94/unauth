import { createError, defineEventHandler, getRouterParam } from "nuxt/server";
import type { BlogPost } from "../../../utils/blog";

export default defineEventHandler(async (event) => {
  const { subject, role } = await requireBlogWrite(event, "post:publish");
  const id = getRouterParam(event, "id")!;
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{ rows: BlogPost[] }>`
    UPDATE blog_posts SET status = 'published' WHERE id = ${id} AND status = 'draft'
      AND EXISTS (SELECT 1 FROM blog_roles WHERE user_id = ${subject} AND role = ${role})
    RETURNING id, author, title, status`;
  if (!rows[0]) throw createError({ status: 404, message: "Blog draft unavailable." });

  return { post: rows[0] };
});
