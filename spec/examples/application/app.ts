import { H3, bodyLimit } from "h3";
import { createOpaqueToken, hashOpaqueToken } from "unauth/token";
import type { Grants } from "unauth/z";

import { type Database, transaction } from "./db.ts";
import { signInRequired } from "./session.ts";

export type Application = ReturnType<typeof createApp>;

export function createApp(db: Database, options: { grantsOf?: (subject: string) => Grants } = {}) {
  const app = new H3({
    async onRequest(event) {
      event.context.db = db;
      event.res.headers.set("Cache-Control", "no-store");
      event.res.errHeaders.set("Cache-Control", "no-store");

      const match = /^Bearer ([\w-]{43})$/i.exec(event.req.headers.get("authorization") ?? "");
      if (match?.[1]) event.context.bearerHash = await hashOpaqueToken(match[1]);
    },
  }).use(bodyLimit(16_384));

  const consume = db.prepare(
    "DELETE FROM logins WHERE hash = ? AND expiresAt > ? RETURNING subject",
  );
  const save = db.prepare(
    "INSERT INTO sessions (hash, subject, expiresAt, grants) VALUES (?, ?, ?, ?)",
  );

  app.post("/session", async (event) => {
    const hash = event.context.bearerHash;
    if (!hash) throw signInRequired();
    const next = await createOpaqueToken();

    transaction(db, () => {
      const now = Date.now();
      const subject = consume.get(hash, now)?.subject;
      if (typeof subject !== "string") throw signInRequired();

      const grants = options.grantsOf?.(subject);
      save.run(next.hash, subject, now + 30 * 60_000, grants ? JSON.stringify(grants) : null);
    });

    return { token: next.token };
  });

  // Only the in-process walkthrough can issue a code. No HTTP route accepts a user name as proof.
  const login = db.prepare(`INSERT INTO logins (hash, subject, expiresAt)
    SELECT ?, id, ? FROM users WHERE id = ?`);

  async function createLoginCode(user: string): Promise<string> {
    const code = await createOpaqueToken();
    const result = login.run(code.hash, Date.now() + 5 * 60_000, user);
    if (!result.changes) throw new Error("The walkthrough must seed this user before sign-in.");
    return code.token;
  }

  return Object.assign(app, { createLoginCode });
}
