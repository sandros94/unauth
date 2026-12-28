import { defineHandler } from "nuxt/server";

import { withBlogAccess } from "../../utils/access";

export default defineHandler((event) =>
  withBlogAccess(event, "post:read", ({ db, role, answer }) => {
    const posts = db
      .prepare("SELECT id, title, author, status FROM posts ORDER BY rowid")
      .all() as {
      id: string;
      title: string;
      author: string;
      status: "draft" | "published";
    }[];

    return {
      role,
      posts,
      access: { decisions: [answer("post:draft"), answer("post:publish"), answer("user:list")] },
    };
  }),
);
