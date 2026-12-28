import { defineHandler } from "nuxt/server";

import { withBlogAccess } from "../../utils/access";

export default defineHandler((event) =>
  withBlogAccess(event, "user:list", ({ db, answer }) => {
    const users = db
      .prepare(`
      SELECT id, name, role FROM people JOIN statements ON subject = id ORDER BY people.rowid
    `)
      .all() as { id: string; name: string; role: string }[];

    return { users, access: { decisions: [answer("user:manage")] } };
  }),
);
