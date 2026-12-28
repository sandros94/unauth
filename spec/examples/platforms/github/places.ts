import { type H3Event, HTTPError } from "h3";
import { place } from "unauth/z";

import type { Database } from "../../application/db.ts";
import { param } from "../../application/http.ts";
import { catalog } from "./catalog.ts";

export function requireOrg(db: Database, event: H3Event) {
  const org = param(event, "org");
  const row = db.prepare("SELECT enterprise FROM orgs WHERE login = ?").get(org);
  if (typeof row?.enterprise !== "string")
    throw new HTTPError({ status: 404, message: "No such organization." });

  return { org, key: place(catalog, { enterprise: row.enterprise }, { org }).key };
}

export function requireRepo(db: Database, event: H3Event) {
  const org = param(event, "org");
  const name = param(event, "repo");
  const row = db
    .prepare(`SELECT enterprise, outside, visibility FROM repos JOIN orgs ON login = org
    WHERE org = ? AND name = ?`)
    .get(org, name);
  if (!row) throw new HTTPError({ status: 404, message: "No such repository." });
  const { enterprise, outside, visibility } = row;
  if (typeof enterprise !== "string" || typeof visibility !== "string")
    throw new Error("Invalid repository row.");

  const segments = [{ enterprise }, { org }, { repo: name }] as const;
  return {
    org,
    name,
    visibility,
    ownersOnly: outside === "owners",
    key: place(catalog, ...segments).key,
    orgKey: place(catalog, { enterprise }, { org }).key,
    rulesetKey: (ruleset: string) => place(catalog, ...segments, { ruleset }).key,
  };
}
