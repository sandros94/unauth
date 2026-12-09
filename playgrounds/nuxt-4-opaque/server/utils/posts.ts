import { type RequestEvent, createError } from "nuxt/server";
import { eq } from "drizzle-orm";
import { posts } from "../db/schema";

export function listPosts(event: RequestEvent): Promise<Post[]> {
  return useDB(event).query.posts.findMany({
    columns: { id: true, title: true, author: true, status: true },
    orderBy: { createdAt: "asc" },
  });
}

export async function saveDraft(event: RequestEvent, author: string, title: string): Promise<Post> {
  const post: Post = { id: crypto.randomUUID(), title, author, status: "draft" };
  await useDB(event)
    .insert(posts)
    .values({ ...post, createdAt: Date.now() });
  return post;
}

export async function publishPost(event: RequestEvent, id: string): Promise<Post> {
  const [post] = await useDB(event)
    .update(posts)
    .set({ status: "published" })
    .where(eq(posts.id, id))
    .returning({ id: posts.id, title: posts.title, author: posts.author, status: posts.status });
  if (post === undefined)
    throw createError({ status: 404, message: "This post no longer exists." });
  return post;
}
