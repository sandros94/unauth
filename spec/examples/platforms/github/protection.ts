import { type H3, HTTPError } from "h3";

import { canNow } from "../../application/access.ts";
import { forbidden, param, readBody, textOf } from "../../application/http.ts";
import { withSession } from "../../application/session.ts";
import { assertAllowed, setAssignment } from "./authz.ts";
import { catalog } from "./catalog.ts";
import { requireTeam } from "./membership.ts";
import { requireRepo } from "./places.ts";

export function addProtectionRoutes(app: H3) {
  app.post("/repos/:org/:repo/pushes", async (event) => {
    const branch = textOf(await readBody(event), "branch");

    withSession(event, (db, { subject }) => {
      const { key, org, name, rulesetKey } = requireRepo(db, event);
      assertAllowed(db, subject, "repo:write", key);

      const protection = db
        .prepare(`SELECT enforceAdmins FROM protections
        WHERE org = ? AND repo = ? AND branch = ?`)
        .get(org, name, branch);
      if (
        protection &&
        (protection.enforceAdmins === 1 ||
          !canNow(db, catalog, { subject, permission: "branch-protection:bypass", place: key }))
      ) {
        throw forbidden("The branch is protected.");
      }

      const rulesets = db
        .prepare(`SELECT id, bypassRole FROM rulesets
        WHERE org = ? AND repo = ? AND branch = ?`)
        .all(org, name, branch);
      for (const { id, bypassRole } of rulesets) {
        if (typeof id !== "string") throw new Error("Invalid ruleset identifier.");
        if (
          (bypassRole === "admin" || bypassRole === "maintain" || bypassRole === "write") &&
          canNow(db, catalog, { subject, permission: `repo:${bypassRole}`, place: key })
        )
          continue;
        if (
          !canNow(db, catalog, { subject, permission: "ruleset:bypass", place: rulesetKey(id) })
        ) {
          throw forbidden(`Ruleset ${id} blocks the push.`);
        }
      }

      db.prepare("INSERT INTO pushes (org,repo,branch,author) VALUES (?, ?, ?, ?)").run(
        org,
        name,
        branch,
        subject,
      );
    });

    event.res.status = 201;
    return { branch };
  });

  app.put("/repos/:org/:repo/branches/:branch/protection", async (event) => {
    const branch = param(event, "branch");
    const { enforceAdmins } = await readBody(event);
    if (typeof enforceAdmins !== "boolean")
      throw new HTTPError({ status: 400, message: "Supply a boolean for enforceAdmins." });

    return withSession(event, (db, { subject }) => {
      const { key, org, name } = requireRepo(db, event);
      assertAllowed(db, subject, "rules:manage", key);
      db.prepare(`INSERT INTO protections VALUES (?, ?, ?, ?)
        ON CONFLICT (org,repo,branch) DO UPDATE SET enforceAdmins = excluded.enforceAdmins`).run(
        org,
        name,
        branch,
        Number(enforceAdmins),
      );
      return { branch, enforceAdmins };
    });
  });

  app.put("/repos/:org/:repo/rulesets/:ruleset/bypass-role", async (event) => {
    const ruleset = param(event, "ruleset");
    const role = textOf(await readBody(event), "role");
    if (role !== "admin" && role !== "maintain" && role !== "write") {
      throw new HTTPError({ status: 400, message: "Choose write, maintain or admin." });
    }

    return withSession(event, (db, { subject }) => {
      const { key, org, name } = requireRepo(db, event);
      assertAllowed(db, subject, "rules:manage", key);
      const result = db
        .prepare("UPDATE rulesets SET bypassRole = ? WHERE org = ? AND repo = ? AND id = ?")
        .run(role, org, name, ruleset);
      if (!result.changes) throw new HTTPError({ status: 404, message: "No such ruleset." });
      return { ruleset, role };
    });
  });

  app.put("/repos/:org/:repo/rulesets/:ruleset/bypass-teams/:team", (event) => {
    const ruleset = param(event, "ruleset");
    const slug = param(event, "team");

    return withSession(event, (db, { subject }) => {
      const { key, org, name, rulesetKey } = requireRepo(db, event);
      assertAllowed(db, subject, "rules:manage", key);
      if (
        !db
          .prepare("SELECT 1 FROM rulesets WHERE org = ? AND repo = ? AND id = ?")
          .get(org, name, ruleset)
      ) {
        throw new HTTPError({ status: 404, message: "No such ruleset." });
      }

      const team = requireTeam(db, org, slug);
      setAssignment(db, team, rulesetKey(ruleset), "ruleset:bypass");
      return { ruleset, team };
    });
  });
}
