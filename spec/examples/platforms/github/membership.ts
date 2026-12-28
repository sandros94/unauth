import { HTTPError } from "h3";

import type { Database } from "../../application/db.ts";

export function addOrgMember(db: Database, user: string, org: string) {
  const row = db.prepare("SELECT enterprise FROM orgs WHERE login = ?").get(org);
  if (typeof row?.enterprise !== "string") throw new Error("Unknown organization.");

  const add = db.prepare(
    "INSERT INTO memberships (member, team) VALUES (?, ?) ON CONFLICT DO NOTHING",
  );
  add.run(user, `org:${org}`);
  add.run(user, `enterprise:${row.enterprise}`);
}

export function isMember(db: Database, user: string, org: string) {
  return !!db
    .prepare("SELECT 1 FROM memberships WHERE member = ? AND team = ?")
    .get(user, `org:${org}`);
}

export function requireTeam(db: Database, org: string, slug: string) {
  const team = db.prepare("SELECT id FROM teams WHERE org = ? AND slug = ?").get(org, slug)?.id;
  if (typeof team !== "string") throw new HTTPError({ status: 404, message: "No such team." });
  return team;
}

export function addTeamMember(db: Database, user: string, org: string, slug: string) {
  const team = requireTeam(db, org, slug);
  if (!isMember(db, user, org)) {
    throw new HTTPError({ status: 422, message: "Only members of the organization join a team." });
  }

  // No exclusions here. Each ancestor contributes directly, even with multiple paths to it.
  db.prepare(`WITH RECURSIVE ancestors(id, parent) AS (
    SELECT id, parent FROM teams WHERE org = $org AND id = $team
    UNION SELECT t.id, t.parent FROM teams t JOIN ancestors a ON t.id = a.parent WHERE t.org = $org
  ) INSERT INTO memberships (member, team) SELECT $user, id FROM ancestors WHERE true
    ON CONFLICT DO NOTHING`).run({ org, team, user });

  return team;
}
