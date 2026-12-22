import { DatabaseSync } from "node:sqlite";
import { H3, HTTPError, getRouterParam, serve } from "h3";
import { createOpaqueToken, hashOpaqueToken } from "unauth/token";
import { type Rule, defineCatalog, placeChain, placeKey, read, related } from "unauth/z";

const catalog = defineCatalog({
  permissions: ["repo:maintain", "repo:read", "release:deploy"],
  implies: { "repo:maintain": ["repo:read", "release:deploy"] },
  roles: { maintainer: ["repo:maintain"], deployer: ["release:deploy"], reader: ["repo:read"] },
  places: { "/": ["org"], "org": ["project"], "project": ["env"] },
});
const auth = read(catalog);
const deployQuestion = related(catalog, "release:deploy");
const values = JSON.stringify(deployQuestion.values);

/** Each short-lived job token binds one developer to a specific CI installation. */
export async function forge(db: DatabaseSync) {
  db.exec(`
    CREATE TABLE jobs (hash TEXT PRIMARY KEY, developer TEXT NOT NULL, app TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE memberships (member TEXT, team TEXT, PRIMARY KEY (member, team));
    CREATE TABLE installations (app TEXT, project TEXT, role TEXT NOT NULL, PRIMARY KEY (app, project));
    CREATE TABLE environments (project TEXT, env TEXT, place TEXT NOT NULL UNIQUE, PRIMARY KEY (project, env));
    CREATE TABLE rules (subject TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, place TEXT NOT NULL);
    CREATE INDEX by_target ON rules (subject, place, value);
    CREATE TABLE queue (id INTEGER PRIMARY KEY, developer TEXT NOT NULL, app TEXT NOT NULL,
      project TEXT NOT NULL, environment TEXT NOT NULL, created REAL NOT NULL);

    INSERT INTO memberships VALUES ('lea', 'web-team'), ('lea', 'ops'), ('kai', 'web-team');
    INSERT INTO installations VALUES ('ci', 'api', 'deployer'), ('ci', 'web', 'deployer'), ('ci', 'docs', 'reader');
    INSERT INTO rules VALUES
      ('web-team', 'assign', 'maintainer', '/org=acme'),
      ('web-team', 'exclude', 'release:deploy', '/org=acme/project=api'),
      ('ops', 'assign', 'deployer', '/org=acme'),
      ('lea', 'exclude', 'release:deploy', '/org=acme/project=web'),
      ('ops', 'assign', 'deployer', '/org=acme/project=web/env=stage');
  `);
  const addEnvironment = db.prepare("INSERT INTO environments VALUES (?, ?, ?)");
  for (const project of ["api", "web", "web-old", "docs"]) {
    const parent = placeKey("/org=acme", "project", project);
    for (const env of ["stage", "prod"])
      addEnvironment.run(project, env, placeKey(parent, "env", env));
  }
  const [lea, kai] = await Promise.all([createOpaqueToken(), createOpaqueToken()]);
  const issue = db.prepare("INSERT INTO jobs VALUES (?, ?, 'ci', unixepoch() + 600)");
  issue.run(lea.hash, "lea");
  issue.run(kai.hash, "kai");

  db.function("covering_keys", (place) => {
    if (typeof place !== "string") throw new Error("Missing environment key.");
    return JSON.stringify(placeChain(catalog, place));
  });
  db.function("developer_allows", (subject, place, rows, at) => {
    if (
      typeof subject !== "string" ||
      typeof place !== "string" ||
      typeof rows !== "string" ||
      typeof at !== "number"
    ) {
      throw new Error("Invalid developer query.");
    }
    // SQLite builds the JSON solely from the four columns below. The engine checks the rows it reads.
    const rules: Rule[] = JSON.parse(rows);
    return Number(auth.with({ subject, rules, at }).can(deployQuestion, place));
  });
  db.function("installation_allows", (subject, role, place, at) => {
    if (
      typeof subject !== "string" ||
      typeof role !== "string" ||
      typeof place !== "string" ||
      typeof at !== "number"
    ) {
      throw new Error("Invalid installation query.");
    }
    // The join selects the installation for this exact project. It limits the job, not the developer.
    const rules: Rule[] = [{ subject, kind: "assign", value: role }];
    return Number(auth.with({ subject, rules, at }).can(deployQuestion, place));
  });

  const deploy = db.prepare(`
    INSERT INTO queue (developer, app, project, environment, created)
    SELECT j.developer, j.app, e.project, e.env, $at
    FROM jobs j JOIN environments e ON e.project = $project AND e.env = $env
    JOIN installations i ON i.app = j.app AND i.project = e.project
    WHERE j.hash = $hash AND j.expires > $at
      AND installation_allows(j.app, i.role, e.place, $at)
      AND developer_allows(j.developer, e.place, (
        SELECT json_group_array(json_object('subject', subject, 'kind', kind, 'value', value, 'place', place))
        FROM rules
        WHERE subject IN (SELECT j.developer UNION ALL SELECT team FROM memberships WHERE member = j.developer)
          AND place IN (SELECT value FROM json_each(covering_keys(e.place)))
          AND value IN (SELECT value FROM json_each($values))
      ), $at)
    RETURNING id
  `);

  const app = new H3().post("/projects/:project/deployments/:env", async (event) => {
    const match = /^Bearer ([\w-]{43})$/i.exec(event.req.headers.get("authorization") ?? "");
    if (!match) throw new HTTPError({ status: 401, message: "Supply a CI job token." });
    const hash = await hashOpaqueToken(match[1]);
    const queued = deploy.get({
      $hash: hash,
      $project: getRouterParam(event, "project")!,
      $env: getRouterParam(event, "env")!,
      $values: values,
      $at: Date.now() / 1000,
    });
    if (!queued) throw new HTTPError({ status: 403, message: "This job cannot deploy here." });
    event.res.status = 201;
    return queued;
  });
  return { app, tokens: { lea: lea.token, kai: kai.token } };
}

if (import.meta.main) {
  const { app, tokens } = await forge(new DatabaseSync(":memory:"));
  const server = serve(app, { hostname: "127.0.0.1", port: 3101 });
  await server.ready();
  console.log("Local demo only. Job tokens expire in ten minutes:", tokens);
}
