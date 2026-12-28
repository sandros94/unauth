import { createError, defineEventHandler, readBody } from "nuxt/server";
import type { BlogPost } from "../../utils/blog";

export default defineEventHandler(async (event) => {
  const { subject, role } = await requireBlogWrite(event, "post:draft");
  const body: { title?: unknown } | undefined = await readBody(event);
  const title = body?.title;
  if (typeof title !== "string" || !title.trim() || title.length > 160) {
    throw createError({ status: 400, message: "Enter a title of up to 160 characters." });
  }

  const db = await useAccountDatabase();
  const { rows } = await db.sql<{ rows: BlogPost[] }>`
    INSERT INTO blog_posts (id, author, title)
    SELECT ${crypto.randomUUID()}, user_id, ${title.trim()} FROM blog_roles
    WHERE user_id = ${subject} AND role = ${role}
    RETURNING id, author, title, status`;
  if (!rows[0]) throw createError({ status: 403, message: "Refresh your blog access." });

  return { post: rows[0] };
});
