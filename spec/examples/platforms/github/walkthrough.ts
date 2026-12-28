import { defineCatalog, read, validateGrants } from "unauth/z";
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { sqlAgreed } from "../check.ts";
import { type Caller, signedIn, visitor } from "../client.ts";
import { createGitHub } from "./app.ts";
import { CATALOG, catalog } from "./catalog.ts";

const deployed = vi.hoisted((): { catalog?: typeof catalog } => ({}));

vi.mock(import("./catalog.ts"), async (original) => {
  const module = await original();
  return {
    ...module,
    get catalog() {
      return deployed.catalog ?? module.catalog;
    },
  };
});

let github: ReturnType<typeof createGitHub>;
const as = (user: string) => signedIn(github.app, user);
const push = (caller: Caller, repo: string, branch: string) =>
  caller.post(`/repos/acme/${repo}/pushes`, { branch });

beforeEach(() => {
  github = createGitHub();
});

afterEach(() => {
  delete deployed.catalog;
  github.db.close();
});

afterAll(sqlAgreed);

describe("GitHub: who reads a repository", () => {
  it("public repositories are accessible to everyone on the internet", async () => {
    const reply = await visitor(github.app).get("/repos/acme/docs");
    expect(reply).toEqual({
      status: 200,
      body: { org: "acme", name: "docs", visibility: "public" },
    });
  });

  it("private repositories are only accessible to the people given access", async () => {
    expect((await visitor(github.app).get("/repos/acme/api")).status).toBe(401);
    expect((await (await as("vera")).get("/repos/acme/api")).status).toBe(403);
  });

  it("base permissions apply to all members, on any of the organization's repositories", async () => {
    const nina = await as("nina");
    expect((await nina.get("/repos/acme/api")).status).toBe(200);
    expect((await nina.get("/repos/acme/web")).status).toBe(200);
    expect((await push(nina, "api", "fix")).status).toBe(403);
  });

  it("an outside collaborator reaches the repositories given and no other: base permissions do not apply", async () => {
    const carl = await as("carl");
    expect((await carl.get("/repos/acme/api")).status).toBe(200);
    expect((await carl.get("/repos/acme/web")).status).toBe(403);
  });

  it("internal repositories are not visible outside the enterprise, outside collaborators included", async () => {
    expect((await (await as("carl")).get("/repos/acme/handbook")).status).toBe(403);
  });

  it("enterprise members read every internal repository, in organizations they are not a member of too", async () => {
    const lena = await as("lena");
    expect((await lena.get("/repos/acme/handbook")).status).toBe(200);
    expect((await lena.get("/repos/acme/web")).status).toBe(403);
  });

  it("internal repositories are readable even where the base permission is none", async () => {
    const lena = await as("lena");
    expect((await lena.get("/repos/acme-labs/notes")).status).toBe(200);
    expect((await lena.get("/repos/acme-labs/lab")).status).toBe(403);
  });

  it("an enterprise owner outside every organization does not reach its repositories", async () => {
    const erin = await as("erin");
    expect((await erin.get("/repos/acme/api")).status).toBe(403);
    expect((await erin.get("/repos/acme/handbook")).status).toBe(403);
  });
});

describe("GitHub: repository roles and teams", () => {
  it("organization owners have admin access to every repository of the organization", async () => {
    const olivia = await as("olivia");
    expect((await olivia.get("/repos/acme/web")).status).toBe(200);
    expect((await olivia.post("/repos/acme/web/issues/1/labels", { label: "bug" })).status).toBe(
      201,
    );
  });

  it("applying labels takes triage or above: read does not, write does", async () => {
    const label = { label: "bug" };
    expect((await (await as("carl")).post("/repos/acme/api/issues/1/labels", label)).status).toBe(
      403,
    );
    expect((await (await as("tess")).post("/repos/acme/api/issues/1/labels", label)).status).toBe(
      201,
    );
  });

  it("child teams inherit the parent's access permissions", async () => {
    const tess = await as("tess");
    expect(await push(tess, "api", "feature")).toEqual({
      status: 201,
      body: { branch: "feature" },
    });
    expect((await push(tess, "web", "feature")).status).toBe(201);
  });

  it("changing a repository's visibility takes admin: maintain is refused", async () => {
    const reply = await (
      await as("tess")
    ).put("/repos/acme/web/visibility", { visibility: "public" });
    expect(reply.status).toBe(403);
  });

  it("changing from private to internal gives every member of the enterprise read access", async () => {
    const olivia = await as("olivia");
    expect(
      (await olivia.put("/repos/acme/web/visibility", { visibility: "internal" })).status,
    ).toBe(200);
    expect((await (await as("lena")).get("/repos/acme/web")).status).toBe(200);
    expect((await (await as("carl")).get("/repos/acme/web")).status).toBe(403);
  });

  it("a team is granted a role on a repository, and its members hold it", async () => {
    const olivia = await as("olivia");
    expect((await olivia.put("/repos/acme/web/teams/release", { role: "write" })).status).toBe(200);
    expect((await push(await as("rob"), "web", "feature")).status).toBe(201);
  });
});

describe("GitHub: members and outside collaborators", () => {
  it("anyone with admin access to a repository adds outside collaborators, and nobody below admin does", async () => {
    const ada = await as("ada");
    const added = await ada.put("/repos/acme/api/collaborators/vera", { role: "triage" });
    expect(added).toEqual({ status: 200, body: { user: "vera", role: "triage", outside: true } });
    expect((await (await as("vera")).get("/repos/acme/api")).status).toBe(200);
    const refused = await (
      await as("tess")
    ).put("/repos/acme/api/collaborators/carl", { role: "write" });
    expect(refused.status).toBe(403);
  });

  it("the organization can restrict adding outside collaborators to its owners", async () => {
    const ada = await as("ada");
    const olivia = await as("olivia");
    expect((await ada.put("/orgs/acme/outside-collaborators", { policy: "owners" })).status).toBe(
      403,
    );
    expect(
      (await olivia.put("/orgs/acme/outside-collaborators", { policy: "owners" })).status,
    ).toBe(200);
    expect((await ada.put("/repos/acme/api/collaborators/lena", { role: "read" })).status).toBe(
      403,
    );
    expect((await olivia.put("/repos/acme/api/collaborators/lena", { role: "read" })).status).toBe(
      200,
    );
  });

  it("a member removed as a collaborator keeps access through the base permission", async () => {
    const ada = await as("ada");
    expect((await ada.put("/repos/acme/api/collaborators/rob", { role: "maintain" })).status).toBe(
      200,
    );
    const existing = await as("rob");
    expect((await existing.get("/repos/acme/api/controls")).body).toEqual({
      label: true,
      push: true,
    });
    expect((await push(existing, "api", "hotfix")).status).toBe(201);
    expect((await ada.delete("/repos/acme/api/collaborators/rob")).status).toBe(200);
    // The toolbar still shows the old hints. Neither button confers permission.
    expect((await existing.get("/repos/acme/api/controls")).body).toEqual({
      label: true,
      push: true,
    });
    expect((await push(existing, "api", "hotfix")).status).toBe(403);
    expect((await existing.post("/repos/acme/api/issues/1/labels", { label: "bug" })).status).toBe(
      403,
    );
    const rob = await as("rob");
    expect((await rob.get("/repos/acme/api")).status).toBe(200);
    expect((await push(rob, "api", "hotfix")).status).toBe(403);
  });

  it("teams are made of members only: an outside collaborator cannot join one", async () => {
    const olivia = await as("olivia");
    expect((await olivia.put("/orgs/acme/teams/release/members/carl")).status).toBe(422);
    expect((await olivia.put("/orgs/acme/teams/release/members/nina")).status).toBe(200);
    expect((await (await as("ada")).put("/orgs/acme/teams/release/members/tess")).status).toBe(403);
  });

  it("a base permission change is the owners', reaches every member, and never goes below read on internal repositories", async () => {
    const refused = await (
      await as("ada")
    ).put("/orgs/acme/base-permission", { permission: "none" });
    expect(refused.status).toBe(403);
    const olivia = await as("olivia");
    expect((await olivia.put("/orgs/acme/base-permission", { permission: "none" })).status).toBe(
      200,
    );
    const nina = await as("nina");
    expect((await nina.get("/repos/acme/api")).status).toBe(403);
    expect((await nina.get("/repos/acme/handbook")).status).toBe(200);
    expect((await olivia.put("/orgs/acme/base-permission", { permission: "write" })).status).toBe(
      200,
    );
    expect((await push(await as("nina"), "api", "docs")).status).toBe(201);
  });
});

describe("GitHub: protections and rulesets", () => {
  it("branch protection does not restrict admins nor custom roles allowed to bypass it", async () => {
    expect((await push(await as("tess"), "api", "main")).status).toBe(403);
    expect((await push(await as("ada"), "api", "main")).status).toBe(201);
    expect((await push(await as("mark"), "api", "main")).status).toBe(201);
  });

  it("'do not allow bypassing' applies the protection to admins and bypassing roles too", async () => {
    const ada = await as("ada");
    expect(
      (await ada.put("/repos/acme/api/branches/main/protection", { enforceAdmins: true })).status,
    ).toBe(200);
    expect((await push(ada, "api", "main")).status).toBe(403);
    expect((await push(await as("mark"), "api", "main")).status).toBe(403);
  });

  it("a ruleset restricts even owners and admins who are not on its bypass list", async () => {
    const reply = await push(await as("olivia"), "web", "main");
    expect(reply.status).toBe(403);
    expect(reply.body).toEqual(
      expect.objectContaining({ message: "Ruleset main-guard blocks the push." }),
    );
    expect((await push(await as("tess"), "web", "main")).status).toBe(403);
  });

  it("managing rulesets is admin only, and an admin puts a team on the bypass list without bypassing it", async () => {
    const path = "/repos/acme/web/rulesets/main-guard/bypass-teams/release";
    const refused = await (await as("tess")).put(path);
    expect(refused.status).toBe(403);
    expect((await (await as("olivia")).put(path)).status).toBe(200);
    expect(
      (await (await as("olivia")).put("/repos/acme/web/teams/release", { role: "write" })).status,
    ).toBe(200);
    expect((await push(await as("rob"), "web", "main")).status).toBe(201);
    expect((await push(await as("olivia"), "web", "main")).status).toBe(403);
  });

  it("a role on the bypass list lets its holders bypass: admin, then maintain", async () => {
    const olivia = await as("olivia");
    const path = "/repos/acme/web/rulesets/main-guard/bypass-role";
    expect((await olivia.put(path, { role: "admin" })).status).toBe(200);
    expect((await push(olivia, "web", "main")).status).toBe(201);
    expect((await push(await as("tess"), "web", "main")).status).toBe(403);
    expect((await olivia.put(path, { role: "maintain" })).status).toBe(200);
    expect((await push(await as("tess"), "web", "main")).status).toBe(201);
  });
});

describe("GitHub: changes during a session", () => {
  it("reselects evidence for a new read role on the first label write after deployment", async () => {
    const carl = await as("carl");
    const label = { label: "bug" };
    const api = "/enterprise=acme-corp/org=acme/repo=api";

    expect((await carl.get("/repos/acme/api/controls")).body).toEqual({
      label: false,
      push: false,
    });
    expect((await carl.post("/repos/acme/api/issues/1/labels", label)).status).toBe(403);
    const before = read(catalog).with(editorSnapshot("carl"));
    expect(before.can("repo:triage", api)).toBe(false);
    expect(before.can("repo:admin", api)).toBeUndefined();
    expect(before.can("repo:triage", "/enterprise=acme-corp/org=acme/repo=web")).toBeUndefined();

    deployed.catalog = defineCatalog({
      ...CATALOG,
      roles: { ...CATALOG.roles, read: ["repo:triage"] },
    });
    // The old selection omitted read. Interpreting it under the new catalog isn't enough.
    expect(read(catalog).with(editorSnapshot("carl")).can("repo:triage", api)).toBe(false);
    expect(await carl.post("/repos/acme/api/issues/1/labels", label)).toEqual({
      status: 201,
      body: { issue: 1, labels: ["bug"] },
    });
    expect(read(catalog).with(editorSnapshot("carl")).can("repo:triage", api)).toBe(true);
    expect((await carl.get("/repos/acme/api/controls")).body).toEqual({ label: true, push: false });
  });

  it("reselects the editor snapshot when its exact target or catalog changes", async () => {
    const rob = await as("rob");
    const ada = await as("ada");
    expect((await ada.put("/repos/acme/api/collaborators/rob", { role: "write" })).status).toBe(
      200,
    );

    expect((await rob.get("/repos/acme/api/controls")).body).toEqual({ label: true, push: true });
    expect((await rob.get("/repos/acme/web/controls")).body).toEqual({ label: false, push: false });

    deployed.catalog = defineCatalog({
      ...CATALOG,
      roles: { ...CATALOG.roles, read: ["repo:triage"] },
    });
    expect((await rob.get("/repos/acme/web/controls")).body).toEqual({ label: true, push: false });
  });

  it("does not return new repository details or controls after collaborator removal", async () => {
    const carl = await as("carl");
    const ada = await as("ada");
    expect((await carl.get("/repos/acme/api/controls")).status).toBe(200);
    expect(await ada.delete("/repos/acme/api/collaborators/carl")).toEqual({
      status: 200,
      body: { user: "carl" },
    });
    expect((await carl.get("/repos/acme/api")).status).toBe(403);
    expect((await carl.get("/repos/acme/api/controls")).status).toBe(403);
  });

  it("adds the parent team's contributions when a member joins a child team", async () => {
    const olivia = await as("olivia");
    const nina = await as("nina");
    expect((await push(nina, "api", "fix")).status).toBe(403);
    expect(await olivia.put("/orgs/acme/teams/eng-web/members/nina")).toEqual({
      status: 200,
      body: { team: "team:acme:eng-web", user: "nina" },
    });
    expect((await push(nina, "api", "fix")).status).toBe(201);
    expect((await push(nina, "web", "fix")).status).toBe(201);
    expect((await nina.get("/repos/other/api")).status).toBe(403);
    expect((await nina.get("/repos/other/handbook")).status).toBe(403);
    expect((await olivia.put("/orgs/other/teams/eng/members/nina")).status).toBe(403);
  });

  it("keeps ruleset bypass separate from both writing and administration", async () => {
    const olivia = await as("olivia");
    const rob = await as("rob");
    const path = "/repos/acme/web/rulesets/main-guard/bypass-teams/release";
    expect((await olivia.put(path)).status).toBe(200);
    expect((await push(rob, "web", "main")).status).toBe(403);
    expect((await rob.put(path)).status).toBe(403);
    expect(
      (
        await (
          await as("mark")
        ).put("/repos/acme/api/branches/main/protection", { enforceAdmins: true })
      ).status,
    ).toBe(403);
  });

  it("does not delegate arbitrary rules or let account names remove team assignments", async () => {
    const ada = await as("ada");
    for (const role of ["*", "owner", "member:manage", "ruleset-bypass"]) {
      expect((await ada.put("/repos/acme/api/collaborators/vera", { role })).status).toBe(400);
    }
    expect((await ada.delete("/repos/acme/api/collaborators/team:acme:eng")).status).toBe(404);
    expect((await push(await as("tess"), "api", "feature")).status).toBe(201);
  });
});

function editorSnapshot(subject: string) {
  const row = github.db.prepare("SELECT grants FROM sessions WHERE subject = ?").get(subject);
  const grants: unknown = JSON.parse(String(row?.grants));
  validateGrants(grants);
  return { subject, grants };
}
