import { HTTPError } from "h3";

import { createApp } from "../../application/app.ts";
import { createDatabase, transaction } from "../../application/db.ts";
import { forbidden, param, readBody, textOf } from "../../application/http.ts";
import { requireSessionGrants, withSession } from "../../application/session.ts";
import { POST_PERMISSIONS, assertAllowedNow, assign, auth, grantsOf } from "./authz.ts";

export function createAppendixA1() {
  const db = createDatabase();
  const app = createApp(db, { grantsOf: (subject) => grantsOf(db, subject) });

  transaction(db, () => {
    db.exec(`
      CREATE TABLE assignments (
        subject TEXT REFERENCES users(id),
        value TEXT,
        PRIMARY KEY (subject, value)
      ) STRICT;
      CREATE TABLE posts (
        id INTEGER PRIMARY KEY,
        status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'publish'))
      ) STRICT;
      INSERT INTO users VALUES ('ed'), ('assistant');
      INSERT INTO posts DEFAULT VALUES;
    `);
    assign(db, "ed", "*");
    assign(db, "assistant", "post:read");
    assign(db, "assistant", "post:draft");
  });

  // These flags describe the sign-in snapshot. They never authorize a write.
  app.get("/session", (event) => {
    const [read, draft, publish] = auth.with(requireSessionGrants(event)).can(POST_PERMISSIONS);
    return { read, draft, publish };
  });

  const post = db.prepare("SELECT CAST(id AS TEXT) AS id, status FROM posts WHERE id = ?");
  const draft = db.prepare(
    "INSERT INTO posts DEFAULT VALUES RETURNING CAST(id AS TEXT) AS id, status",
  );
  const publish = db.prepare(`UPDATE posts SET status = 'publish' WHERE id = ?
    RETURNING CAST(id AS TEXT) AS id, status`);

  app.get("/posts/:id", (event) => {
    if (!auth.with(requireSessionGrants(event)).can("post:read")) {
      throw forbidden("You can't read this post.");
    }

    return requirePost(post.get(param(event, "id")));
  });

  app.post("/posts", (event) => {
    const created = withSession(event, (tx, { subject }) => {
      assertAllowedNow(tx, subject, "post:draft");
      return draft.get();
    });

    event.res.status = 201;
    return created;
  });

  app.post("/posts/:id/publish", (event) => {
    const id = param(event, "id");

    return withSession(event, (tx, { subject }) => {
      assertAllowedNow(tx, subject, "post:publish");
      return requirePost(publish.get(id));
    });
  });

  const user = db.prepare("SELECT 1 FROM users WHERE id = ?");

  app.post("/allows", async (event) => {
    const body = await readBody(event);
    const subject = textOf(body, "subject");
    const permission = textOf(body, "permission");
    if (!POST_PERMISSIONS.some((value) => value === permission)) {
      throw new HTTPError({ status: 400, message: "Choose a single post permission." });
    }

    return withSession(event, (tx, session) => {
      assertAllowedNow(tx, session.subject, "access:manage");
      if (!user.get(subject)) throw new HTTPError({ status: 404, message: "User not found." });
      assign(tx, subject, permission);
      return { subject, permission };
    });
  });

  return { app, db };
}

function requirePost(post: Record<string, unknown> | undefined) {
  if (!post) throw new HTTPError({ status: 404, message: "Post not found." });
  return post;
}
