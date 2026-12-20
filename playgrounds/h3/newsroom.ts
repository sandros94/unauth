import { DatabaseSync } from "node:sqlite";
import { H3, HTTPError, getRouterParam, serve, type H3Event } from "h3";
import { createOpaqueToken, hashOpaqueToken } from "unauth/token";
import { type Permission, type Statement, can, defineCatalog, relatedValues } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["post:publish", "post:edit-others", "author:suspend"],
  roles: { writer: ["post:publish"], editor: ["writer", "post:edit-others", "author:suspend"] },
  places: false,
});

/** A new, isolated site for each walkthrough. Only the local launcher gets the sign-in codes. */
export async function newsroom(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE logins (hash TEXT PRIMARY KEY, subject TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE sessions (hash TEXT PRIMARY KEY, subject TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE authors (id TEXT PRIMARY KEY);
    CREATE TABLE posts (id TEXT PRIMARY KEY, author TEXT NOT NULL REFERENCES authors, published INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE statements (id TEXT PRIMARY KEY, subject TEXT NOT NULL REFERENCES authors, kind TEXT NOT NULL, value TEXT NOT NULL);
    CREATE INDEX by_question ON statements (subject, value);
    INSERT INTO authors VALUES ('author'), ('editor');
    INSERT INTO posts(id, author) VALUES ('first', 'author'), ('next', 'author'), ('other', 'editor');
    INSERT INTO statements VALUES ('1', 'author', 'assign', 'writer'), ('2', 'editor', 'assign', 'editor');
  `);
  const [author, editor] = await Promise.all([createOpaqueToken(), createOpaqueToken()]);
  const login = db.prepare("INSERT INTO logins VALUES (?, ?, unixepoch() + 300)");
  login.run(author.hash, "author");
  login.run(editor.hash, "editor");

  const consume = db.prepare(
    "DELETE FROM logins WHERE hash = ? AND expires > unixepoch() RETURNING subject",
  );
  const issue = db.prepare("INSERT INTO sessions VALUES (?, ?, unixepoch() + 1800)");
  const session = db.prepare(
    "SELECT subject FROM sessions WHERE hash = ? AND expires > unixepoch()",
  );
  const post = db.prepare("SELECT author, published FROM posts WHERE id = ?");
  const publish = db.prepare("UPDATE posts SET published = 1 WHERE id = ?");
  // This site keeps one suspension per author. Other statements have independent ids.
  const suspend = db.prepare(`INSERT INTO statements
    SELECT 'suspension:' || id, id, 'deny', 'post:publish' FROM authors WHERE id = ?
    ON CONFLICT(id) DO UPDATE SET value = excluded.value`);
  const select = db.prepare(`SELECT kind, value FROM statements
    WHERE subject = ? AND value IN (SELECT value FROM json_each(?))`);

  function requireAccess(subject: string, permissions: Permission[]) {
    const values = new Set(permissions.flatMap((p) => relatedValues(catalog, p)));
    const statements = select
      .all(subject, JSON.stringify([...values]))
      .map(({ kind, value }): Statement => {
        if (
          (kind !== "assign" && kind !== "deny" && kind !== "exclude") ||
          typeof value !== "string"
        ) {
          throw new Error("Invalid editorial statement.");
        }
        return { subject, kind, value };
      });
    const evidence = { subject, statements, at: Date.now() / 1000 };
    if (!permissions.every((p) => can(catalog, evidence, p))) {
      throw new HTTPError({ status: 403, message: "You can't make this change." });
    }
  }

  // No await between BEGIN and COMMIT on the shared connection. Authorization and the write
  // see the same post, author, session and permissions, even if another editor is making changes.
  async function change(event: H3Event, write: (subject: string) => void) {
    const hash = await bearerHash(event);
    db.exec("BEGIN IMMEDIATE");
    try {
      const subject = session.get(hash)?.subject;
      if (typeof subject !== "string") throw signInRequired();
      write(subject);
      db.exec("COMMIT");
      return { ok: true };
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  const app = new H3()
    .post("/sessions", async (event) => {
      const hash = await bearerHash(event);
      const next = await createOpaqueToken();
      const subject = consume.get(hash)?.subject;
      if (typeof subject !== "string") throw signInRequired();
      issue.run(next.hash, subject);
      event.res.headers.set("Cache-Control", "no-store");
      return next.token;
    })
    .post("/posts/:id/publish", (event) =>
      change(event, (subject) => {
        const id = getRouterParam(event, "id")!;
        const draft = post.get(id);
        if (!draft) throw new HTTPError({ status: 404, message: "Post not found." });
        const required: Permission[] = ["post:publish"];
        if (draft.author !== subject) required.push("post:edit-others");
        requireAccess(subject, required);
        if (draft.published) throw new HTTPError({ status: 409, message: "Already published." });
        publish.run(id);
      }),
    )
    .post("/authors/:id/suspend", (event) =>
      change(event, (subject) => {
        requireAccess(subject, ["author:suspend"]);
        const result = suspend.run(getRouterParam(event, "id")!);
        if (!result.changes) throw new HTTPError({ status: 404, message: "Author not found." });
      }),
    );
  return { app, codes: { author: author.token, editor: editor.token } };
}

async function bearerHash(event: H3Event): Promise<string> {
  const match = /^Bearer ([\w-]{43})$/i.exec(event.req.headers.get("authorization") ?? "");
  if (!match) throw signInRequired();
  return hashOpaqueToken(match[1]);
}

function signInRequired(): HTTPError {
  return new HTTPError({ status: 401, message: "Sign in with a valid code or session." });
}

if (import.meta.main) {
  const { app, codes } = await newsroom(new DatabaseSync(":memory:"));
  const server = serve(app, { hostname: "127.0.0.1", port: 3100 });
  await server.ready();
  console.log("Local demo only. One-use sign-in codes expire in five minutes:", codes);
}
