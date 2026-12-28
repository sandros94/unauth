import { createError } from "nuxt/server";

export interface BlogPost {
  id: string;
  author: string;
  title: string;
  status: "draft" | "published";
}

export const BLOG_CATALOG = {
  permissions: ["post:read", "post:draft", "post:publish", "user:list", "user:manage"],
  roles: {
    reader: ["post:read"],
    author: ["reader", "post:draft"],
    editor: ["author", "post:publish"],
    admin: ["editor", "user:list", "user:manage"],
  },
  places: false,
} as const;

export async function readBlogEvidence(subject: string) {
  const db = await useAccountDatabase();
  const { rows } = await db.sql<{ rows: { role: string }[] }>`
    SELECT role FROM blog_roles WHERE user_id = ${subject}`;
  const role = rows[0]?.role;
  if (!role) throw createError({ status: 401, message: "Sign in again." });

  return { subject, rules: [{ subject, kind: "assign", value: role }] } as const;
}
