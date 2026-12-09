export async function listPosts(): Promise<Post[]> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: Post[];
  }>`SELECT id, title, author, status FROM posts ORDER BY created_at, rowid`;
  return rows;
}

export async function saveDraft(author: string, title: string): Promise<Post> {
  const db = await useDB();
  const post: Post = { id: crypto.randomUUID(), title, author, status: "draft" };
  await db.sql`INSERT INTO posts (id, title, author, status, created_at) VALUES (${post.id}, ${post.title}, ${post.author}, ${post.status}, ${Date.now()})`;
  return post;
}

export async function publishPost(id: string): Promise<Post | undefined> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: Post[];
  }>`UPDATE posts SET status = 'published' WHERE id = ${id} RETURNING id, title, author, status`;
  return rows[0];
}

export async function removePost(id: string): Promise<boolean> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { id: string }[];
  }>`DELETE FROM posts WHERE id = ${id} RETURNING id`;
  return rows.length > 0;
}
