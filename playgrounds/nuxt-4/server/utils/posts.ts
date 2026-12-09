import { createError } from "nuxt/server";

export async function listPosts(): Promise<Post[]> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: Post[];
  }>`SELECT id, title, author, status FROM posts ORDER BY created_at`;
  return rows;
}

export async function saveDraft(author: string, title: string): Promise<Post> {
  const db = await useDB();
  const post: Post = { id: crypto.randomUUID(), title, author, status: "draft" };
  await db.sql`INSERT INTO posts (id, title, author, status, created_at) VALUES (${post.id}, ${post.title}, ${post.author}, ${post.status}, ${Date.now()})`;
  return post;
}

export async function publishPost(id: string): Promise<Post> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: Post[];
  }>`UPDATE posts SET status = 'published' WHERE id = ${id} RETURNING id, title, author, status`;
  const post = rows[0];
  if (post === undefined)
    throw createError({ status: 404, message: "This post no longer exists." });
  return post;
}
