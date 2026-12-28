import { defineEventHandler } from "nuxt/server";
import type { BlogPost } from "../../utils/blog";

export default defineEventHandler(async (event) => {
  const { subject, role, access, offset, size } = await requireBlogRead(event, "post:read");
  const canPublish = access.can("post:publish") === true;
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{ rows: BlogPost[] }>`
    SELECT p.id, p.author, p.title, p.status FROM blog_posts p
    JOIN blog_roles actor ON actor.user_id = ${subject}
    WHERE p.status = 'published' OR p.author = ${subject}
      OR (${canPublish ? 1 : 0} AND actor.role = ${role})
    ORDER BY p.rowid DESC LIMIT ${size + 1} OFFSET ${offset}`;

  return { posts: rows.slice(0, size), more: rows.length > size };
});
