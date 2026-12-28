import { HTTPError } from "h3";
import { read } from "unauth/z";
import { createApp } from "../../application/app.ts";
import { createDatabase, transaction } from "../../application/db.ts";
import { forbidden, param, readBody, textOf } from "../../application/http.ts";
import { withSession } from "../../application/session.ts";
import { insertRule } from "../../storage/statements.ts";
import { CAPABILITIES as cap, checkCapabilities } from "./authz.ts";
import { postRoutes } from "./posts.ts";
import { siteRoles } from "./roles.ts";

const users = {
  adele: "administrator",
  edgar: "editor",
  elena: "editor",
  arthur: "author",
  otto: "author",
  dora: "author",
  connie: "contributor",
  cora: "contributor",
  sam: "subscriber",
};

export function createWordPress() {
  const db = createDatabase();
  const app = createApp(db);
  const roles = siteRoles(db);
  const insert = db.prepare("INSERT INTO users VALUES (?) ON CONFLICT DO NOTHING");

  function assign(subject: string, value: string) {
    insertRule(db, roles.catalog, { kind: "assign", subject, value }, { at: Date.now() / 1000 });
  }

  transaction(db, () => {
    for (const [user, role] of Object.entries(users)) {
      insert.run(user);
      assign(user, role);
    }
    assign("cora", cap.publish_posts);
    assign("elena", cap.promote_users);
    insertRule(
      db,
      roles.catalog,
      { kind: "exclude", subject: "dora", value: cap.publish_posts },
      { at: Date.now() / 1000 },
    );
  });

  postRoutes(app, db, roles);
  app.post("/users", async (event) => {
    const user = textOf(await readBody(event), "user");
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(user))
      throw new HTTPError({ status: 400, message: "Choose a lowercase username." });

    return withSession(event, (tx, { subject }) => {
      checkCapabilities(tx, roles.catalog, subject, [cap.create_users]);
      if (!insert.run(user).changes)
        throw new HTTPError({ status: 409, message: "Choose a different username." });
      assign(user, "subscriber");
      event.res.status = 201;
      return { user, role: "subscriber" };
    });
  });

  app.put("/users/:user/role", async (event) => {
    const user = param(event, "user");
    const role = textOf(await readBody(event), "role");

    return withSession(event, (tx, { subject }) => {
      const { catalog } = roles;
      checkCapabilities(tx, catalog, subject, [cap.promote_users]);
      if (!Object.hasOwn(catalog.roles ?? {}, role)) {
        throw new HTTPError({
          status: 400,
          message: "Sorry, you are not allowed to give users that role.",
          data: { issues: [{ code: "ERR_AUTHZ_ROLE_INVALID", path: ["value"] }] },
        });
      }
      if (!tx.prepare("SELECT 1 FROM users WHERE id = ?").get(user))
        throw new HTTPError({ status: 404, message: "User not found." });

      // A personal capability may authorize the change, but cannot rescue a self-demotion.
      if (
        user === subject &&
        !read(catalog)
          .with({ subject, rules: [{ subject, kind: "assign", value: role }] })
          .can(cap.promote_users)
      ) {
        throw forbidden("Sorry, you cannot remove your own role.");
      }

      tx.prepare(
        "DELETE FROM rules WHERE kind = 'assign' AND subject = ? AND value IN (SELECT name FROM roles)",
      ).run(user);
      assign(user, role);
      return { user, role };
    });
  });

  return { app, db, roles };
}
