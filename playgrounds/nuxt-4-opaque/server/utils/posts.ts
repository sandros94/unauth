import { desc, lt } from "drizzle-orm";
import { createError } from "nuxt/server";
import { posts } from "../db/schema";

export const POST_FIELDS = {
  id: posts.id,
  title: posts.title,
  author: posts.author,
  status: posts.status,
};

export function readPosts(before?: unknown) {
  return db
    .select(POST_FIELDS)
    .from(posts)
    .where(before === undefined ? undefined : lt(posts.id, parsePostId(before)))
    .orderBy(desc(posts.id))
    .limit(20);
}

export function parsePostId(input: unknown) {
  if (typeof input !== "string" || !/^[1-9]\d{0,9}$/.test(input) || Number(input) > 2147483647)
    throw createError({ status: 400, message: "Use a valid post ID." });
  return Number(input);
}
