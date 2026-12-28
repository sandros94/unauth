import { type H3Event, HTTPError } from "h3";

import { createApp } from "../../application/app.ts";
import { type Database, createDatabase, transaction } from "../../application/db.ts";
import { param, readBody, textOf } from "../../application/http.ts";
import { requireAuthSession, withSession } from "../../application/session.ts";
import { addAccessRoutes } from "./access.ts";
import { assertAllowed, editorControls, issueEditorGrants } from "./authz.ts";
import { requireRepo } from "./places.ts";
import { addProtectionRoutes } from "./protection.ts";
import { seed } from "./seed.ts";

export function createGitHub() {
  const db = createDatabase();
  transaction(db, () => seed(db));
  const app = createApp(db);

  app.get("/repos/:org/:repo", (event) => {
    const { org, name, visibility } = requireVisibleRepo(db, event);
    return { org, name, visibility };
  });

  app.get("/repos/:org/:repo/controls", (event) => {
    return withSession(event, (tx, { subject }) => {
      const { key } = requireVisibleRepo(tx, event, subject);
      return editorControls(tx, event, subject, key);
    });
  });

  app.put("/repos/:org/:repo/visibility", async (event) => {
    const visibility = textOf(await readBody(event), "visibility");
    if (!["public", "internal", "private"].includes(visibility)) {
      throw new HTTPError({ status: 400, message: "No such visibility." });
    }

    return withSession(event, (tx, { subject }) => {
      const { org, name, key } = requireRepo(tx, event);
      assertAllowed(tx, subject, "repo:admin", key);
      tx.prepare("UPDATE repos SET visibility = ? WHERE org = ? AND name = ?").run(
        visibility,
        org,
        name,
      );
      return { org, name, visibility };
    });
  });

  app.post("/repos/:org/:repo/issues/:issue/labels", async (event) => {
    const label = textOf(await readBody(event), "label");
    const issue = Number(param(event, "issue"));
    if (!Number.isSafeInteger(issue) || issue < 1)
      throw new HTTPError({ status: 400, message: "Supply a positive issue number." });

    const result = withSession(event, (tx, { subject }) => {
      const { org, name, key } = requireRepo(tx, event);
      assertAllowed(tx, subject, "repo:triage", key);
      if (
        !tx
          .prepare("SELECT 1 FROM issues WHERE org = ? AND repo = ? AND issue = ?")
          .get(org, name, issue)
      ) {
        throw new HTTPError({ status: 404, message: "No such issue." });
      }

      tx.prepare("INSERT INTO labels VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING").run(
        org,
        name,
        issue,
        label,
      );
      issueEditorGrants(tx, event, subject, key);
      return { issue, labels: [label] };
    });

    event.res.status = 201;
    return result;
  });

  addAccessRoutes(app);
  addProtectionRoutes(app);

  return { app, db };
}

function requireVisibleRepo(db: Database, event: H3Event, subject?: string) {
  const repo = requireRepo(db, event);
  if (repo.visibility !== "public") {
    const permission = repo.visibility === "internal" ? "internal-repo:read" : "repo:read";
    assertAllowed(db, subject ?? requireAuthSession(event).subject, permission, repo.key);
  }

  return repo;
}
