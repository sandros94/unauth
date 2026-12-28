import { DatabaseSync } from "node:sqlite";
import { serve } from "h3";
import { expect, it } from "vitest";
import { forge } from "./forge.ts";

it("queues a deployment only when both the developer and installation authorize it", async () => {
  const db = new DatabaseSync(":memory:");
  const { app, tokens } = await forge(db);
  const server = serve(app, { hostname: "127.0.0.1", port: 0, silent: true });
  try {
    await server.ready();
    if (!server.url) throw new Error("The forge has no listening address.");
    const origin = new URL(server.url);
    expect(origin.hostname).toBe("127.0.0.1");
    const deploy = async (token: string, project: string, environment = "prod") => {
      const response = await fetch(
        new URL(
          `/projects/${encodeURIComponent(project)}/deployments/${encodeURIComponent(environment)}`,
          origin,
        ),
        {
          method: "POST",
          redirect: "error",
          headers: { authorization: `Bearer ${token}` },
        },
      );
      await response.text();
      return response.status;
    };
    expect(await deploy("missing", "api")).toBe(401);
    expect(await deploy(tokens.kai, "api")).toBe(403);
    expect(await deploy(tokens.lea, "api")).toBe(201);
    expect(await deploy(tokens.lea, "docs")).toBe(403);
    expect(await deploy(tokens.lea, "web")).toBe(403);
    expect(await deploy(tokens.lea, "web", "stage")).toBe(201);
    expect(await deploy(tokens.kai, "web")).toBe(201);
    expect(await deploy(tokens.kai, "web-old")).toBe(403);
    expect(await deploy(tokens.lea, "api", "missing")).toBe(403);
    db.exec("UPDATE jobs SET expires = 0 WHERE developer = 'kai'");
    expect(await deploy(tokens.kai, "web")).toBe(403);
    db.exec("DELETE FROM memberships WHERE member = 'lea' AND team = 'ops'");
    expect(await deploy(tokens.lea, "api")).toBe(403);
    db.exec("INSERT INTO memberships VALUES ('lea', 'ops')");
    db.exec(
      "INSERT INTO rules VALUES ('web-team', 'deny', 'release:deploy', '/org=acme/project=web')",
    );
    expect(await deploy(tokens.lea, "web", "stage")).toBe(403);
    db.exec("DELETE FROM installations WHERE project = 'api'");
    expect(await deploy(tokens.lea, "api")).toBe(403);
    expect(
      db.prepare("SELECT developer, project, environment FROM queue ORDER BY id").all(),
    ).toEqual([
      { developer: "lea", project: "api", environment: "prod" },
      { developer: "lea", project: "web", environment: "stage" },
      { developer: "kai", project: "web", environment: "prod" },
    ]);
  } finally {
    await server.close();
    db.close();
  }
});
