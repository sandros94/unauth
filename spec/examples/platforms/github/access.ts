import { type H3, HTTPError } from "h3";

import type { Database } from "../../application/db.ts";
import { param, readBody, textOf } from "../../application/http.ts";
import { withSession } from "../../application/session.ts";
import { assertAllowed, setAssignment } from "./authz.ts";
import { requireRole } from "./catalog.ts";
import { addTeamMember, isMember, requireTeam } from "./membership.ts";
import { requireOrg, requireRepo } from "./places.ts";

export function addAccessRoutes(app: H3) {
  app.put("/repos/:org/:repo/collaborators/:user", async (event) => {
    const user = param(event, "user");
    const role = requireRole((await readBody(event)).role);

    return withSession(event, (db, { subject }) => {
      const repo = requireRepo(db, event);
      assertAllowed(db, subject, "access:manage", repo.key);
      assertUser(db, user);
      const outside = !isMember(db, user, repo.org);
      if (outside && repo.ownersOnly) assertAllowed(db, subject, "member:manage", repo.orgKey);

      setAssignment(db, user, repo.key, role);
      return { user, role, outside };
    });
  });

  app.delete("/repos/:org/:repo/collaborators/:user", (event) => {
    const user = param(event, "user");

    return withSession(event, (db, { subject }) => {
      const repo = requireRepo(db, event);
      assertAllowed(db, subject, "access:manage", repo.key);
      assertUser(db, user);
      setAssignment(db, user, repo.key, null);
      return { user };
    });
  });

  app.put("/repos/:org/:repo/teams/:team", async (event) => {
    const role = requireRole((await readBody(event)).role);
    const slug = param(event, "team");

    return withSession(event, (db, { subject }) => {
      const repo = requireRepo(db, event);
      assertAllowed(db, subject, "access:manage", repo.key);
      const team = requireTeam(db, repo.org, slug);
      setAssignment(db, team, repo.key, role);
      return { team, role };
    });
  });

  app.put("/orgs/:org/base-permission", async (event) => {
    const permission = textOf(await readBody(event), "permission");
    if (
      permission !== "none" &&
      permission !== "read" &&
      permission !== "write" &&
      permission !== "admin"
    ) {
      throw new HTTPError({ status: 400, message: "No such base permission." });
    }

    return withSession(event, (db, { subject }) => {
      const { org, key } = requireOrg(db, event);
      assertAllowed(db, subject, "member:manage", key);
      setAssignment(db, `org:${org}`, key, permission === "none" ? null : permission);
      return { org, permission };
    });
  });

  app.put("/orgs/:org/outside-collaborators", async (event) => {
    const policy = textOf(await readBody(event), "policy");
    if (policy !== "admins" && policy !== "owners")
      throw new HTTPError({ status: 400, message: "No such policy." });

    return withSession(event, (db, { subject }) => {
      const { org, key } = requireOrg(db, event);
      assertAllowed(db, subject, "member:manage", key);
      db.prepare("UPDATE orgs SET outside = ? WHERE login = ?").run(policy, org);
      return { org, policy };
    });
  });

  app.put("/orgs/:org/teams/:team/members/:user", (event) => {
    const user = param(event, "user");
    const slug = param(event, "team");

    return withSession(event, (db, { subject }) => {
      const { org, key } = requireOrg(db, event);
      assertAllowed(db, subject, "member:manage", key);
      const team = addTeamMember(db, user, org, slug);
      return { team, user };
    });
  });
}

function assertUser(db: Database, user: string) {
  if (!db.prepare("SELECT 1 FROM users WHERE id = ?").get(user))
    throw new HTTPError({ status: 404, message: "No such user." });
}
