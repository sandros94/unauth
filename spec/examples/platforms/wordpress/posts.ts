import { type H3Event, HTTPError } from "h3";
import type { Catalog } from "unauth/z";
import { canNow } from "../../application/access.ts";
import type { Application } from "../../application/app.ts";
import type { Database } from "../../application/db.ts";
import { param, readBody, textOf } from "../../application/http.ts";
import { findAuthSession, requireAuthSession, withSession } from "../../application/session.ts";
import { CAPABILITIES as cap, type Capability, checkCapabilities } from "./authz.ts";
const statuses = ["draft", "pending", "private", "publish", "future"];

function requiredFor(
  action: "edit" | "delete",
  subject: string,
  post: { author: string; status: string },
): [Capability, ...Capability[]] {
  const published = post.status === "publish" || post.status === "future";
  const edit = action === "edit";
  const publishedCap = edit ? cap.edit_published_posts : cap.delete_published_posts;
  if (subject === post.author)
    return [published ? publishedCap : edit ? cap.edit_posts : cap.delete_posts];

  const others = edit ? cap.edit_others_posts : cap.delete_others_posts;
  if (published) return [others, publishedCap];
  if (post.status === "private")
    return [others, edit ? cap.edit_private_posts : cap.delete_private_posts];
  return [others];
}

export function postRoutes(app: Application, db: Database, roles: { readonly catalog: Catalog }) {
  db.exec(`CREATE TABLE posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT NOT NULL REFERENCES users(id),
    status TEXT NOT NULL, title TEXT NOT NULL
  ) STRICT;
  INSERT INTO posts (author, status, title) VALUES
    ('arthur', 'publish', 'Hello world'), ('arthur', 'draft', 'Arthur''s draft'),
    ('arthur', 'private', 'Arthur''s notes'), ('otto', 'draft', 'Otto''s draft'),
    ('otto', 'publish', 'Otto''s story'), ('connie', 'pending', 'Connie''s pitch'),
    ('otto', 'private', 'Otto''s notes'), ('dora', 'draft', 'Dora''s draft'),
    ('cora', 'draft', 'Cora''s draft'), ('dora', 'publish', 'Dora''s story');`);

  function lookup(event: H3Event) {
    const id = param(event, "id");
    const row = db.prepare("SELECT id, author, status, title FROM posts WHERE id = ?").get(id);
    if (!row) throw new HTTPError({ status: 404, message: "Post not found." });
    const { author, status, title } = row;
    if (
      typeof row.id !== "number" ||
      typeof author !== "string" ||
      typeof status !== "string" ||
      typeof title !== "string" ||
      !statuses.includes(status)
    ) {
      throw new Error("Invalid post row.");
    }
    return { id: row.id, author, status, title };
  }

  app.get("/posts", (event) => {
    const session = findAuthSession(event);
    const at = Date.now() / 1000;
    const can = (permission: Capability) =>
      session && canNow(db, roles.catalog, { subject: session.subject, permission, at });
    const own = can(cap.read) ? session?.subject : null;
    const others = can(cap.read_private_posts);
    return db
      .prepare(`SELECT id, author, status, title FROM posts WHERE status = 'publish'
      OR (status = 'private' AND (author = ? OR (author <> ? AND ?))) ORDER BY id LIMIT 50`)
      .all(own ?? null, session?.subject ?? null, others ? 1 : 0);
  });

  app.get("/posts/:id", (event) => {
    const post = lookup(event);
    if (post.status === "publish") return post;
    const { subject } = requireAuthSession(event);
    if (post.author === subject) checkCapabilities(db, roles.catalog, subject, [cap.read]);
    else if (post.status === "private")
      checkCapabilities(db, roles.catalog, subject, [cap.read_private_posts]);
    else checkCapabilities(db, roles.catalog, subject, requiredFor("edit", subject, post));
    return post;
  });

  app.post("/posts", async (event) => {
    const title = textOf(await readBody(event), "title");
    return withSession(event, (tx, { subject }) => {
      checkCapabilities(tx, roles.catalog, subject, [cap.edit_posts]);
      const created = tx
        .prepare(
          "INSERT INTO posts (author, status, title) VALUES (?, 'draft', ?) RETURNING id, author, status, title",
        )
        .get(subject, title);
      event.res.status = 201;
      return created;
    });
  });

  app.put("/posts/:id", async (event) => {
    const body = await readBody(event);
    const title = Object.hasOwn(body, "title") ? textOf(body, "title") : undefined;
    const status = Object.hasOwn(body, "status") ? textOf(body, "status") : undefined;
    if ((!status && !title) || (status && !statuses.includes(status)))
      throw new HTTPError({ status: 400, message: "Choose a valid post status or title." });

    return withSession(event, (tx, { subject }) => {
      const post = lookup(event);
      const required = requiredFor("edit", subject, post);
      if (status && status !== post.status && ["publish", "future", "private"].includes(status))
        required.push(cap.publish_posts);
      checkCapabilities(tx, roles.catalog, subject, required);
      return tx
        .prepare(
          "UPDATE posts SET title = ?, status = ? WHERE id = ? RETURNING id, author, status, title",
        )
        .get(title ?? post.title, status ?? post.status, post.id);
    });
  });

  app.delete("/posts/:id", (event) =>
    withSession(event, (tx, { subject }) => {
      const post = lookup(event);
      checkCapabilities(tx, roles.catalog, subject, requiredFor("delete", subject, post));
      return tx.prepare("DELETE FROM posts WHERE id = ? RETURNING id").get(post.id);
    }),
  );
}
