import { place } from "unauth/z";

import type { Database } from "../../application/db.ts";
import { setAssignment } from "./authz.ts";
import { catalog } from "./catalog.ts";
import { addOrgMember, addTeamMember, requireTeam } from "./membership.ts";

export function seed(db: Database) {
  db.exec(`
    ALTER TABLE sessions ADD COLUMN editorCatalog TEXT;
    CREATE TABLE orgs (
      login TEXT PRIMARY KEY CHECK(instr(login, ':') = 0),
      enterprise TEXT NOT NULL,
      outside TEXT NOT NULL DEFAULT 'admins' CHECK(outside IN ('admins', 'owners'))
    ) STRICT;
    CREATE TABLE teams (
      org TEXT NOT NULL REFERENCES orgs(login),
      slug TEXT NOT NULL CHECK(instr(slug, ':') = 0),
      id TEXT GENERATED ALWAYS AS ('team:' || org || ':' || slug) STORED UNIQUE,
      parent TEXT,
      PRIMARY KEY (org, slug),
      UNIQUE (org, id),
      FOREIGN KEY (org, parent) REFERENCES teams(org, id)
    ) STRICT;
    CREATE TABLE repos (
      org TEXT NOT NULL REFERENCES orgs(login),
      name TEXT NOT NULL,
      visibility TEXT NOT NULL CHECK(visibility IN ('public', 'private', 'internal')),
      PRIMARY KEY (org, name)
    ) STRICT;
    CREATE TABLE issues (
      org TEXT, repo TEXT, issue INTEGER,
      PRIMARY KEY (org, repo, issue),
      FOREIGN KEY (org, repo) REFERENCES repos(org, name)
    ) STRICT;
    CREATE TABLE labels (
      org TEXT, repo TEXT, issue INTEGER, label TEXT,
      PRIMARY KEY (org, repo, issue, label),
      FOREIGN KEY (org, repo, issue) REFERENCES issues(org, repo, issue)
    ) STRICT;
    CREATE TABLE pushes (
      org TEXT NOT NULL, repo TEXT NOT NULL, branch TEXT NOT NULL,
      author TEXT NOT NULL REFERENCES users(id),
      FOREIGN KEY (org, repo) REFERENCES repos(org, name)
    ) STRICT;
    CREATE TABLE protections (
      org TEXT, repo TEXT, branch TEXT,
      enforceAdmins INTEGER NOT NULL DEFAULT 0 CHECK(enforceAdmins IN (0,1)),
      PRIMARY KEY (org, repo, branch),
      FOREIGN KEY (org, repo) REFERENCES repos(org, name)
    ) STRICT;
    CREATE TABLE rulesets (
      org TEXT, repo TEXT, id TEXT,
      branch TEXT NOT NULL,
      bypassRole TEXT CHECK(bypassRole IN ('write', 'maintain', 'admin')),
      PRIMARY KEY (org, repo, id),
      FOREIGN KEY (org, repo) REFERENCES repos(org, name)
    ) STRICT;
    CREATE INDEX rulesets_by_branch ON rulesets(org, repo, branch);

    INSERT INTO users VALUES ('olivia'), ('ada'), ('mark'), ('nina'), ('tess'), ('rob'),
      ('carl'), ('lena'), ('erin'), ('vera');
    INSERT INTO orgs (login, enterprise) VALUES ('acme','acme-corp'),
      ('acme-labs','acme-corp'), ('other','other-corp');
    INSERT INTO teams (org, slug, parent) VALUES ('acme','eng',NULL),
      ('acme','eng-web','team:acme:eng'), ('acme','release',NULL), ('other','eng',NULL);
    INSERT INTO repos VALUES ('acme','api','private'), ('acme','web','private'),
      ('acme','handbook','internal'), ('acme','docs','public'),
      ('acme-labs','lab','private'), ('acme-labs','notes','internal'),
      ('other','api','private'), ('other','handbook','internal');
    INSERT INTO issues VALUES ('acme','api',1), ('acme','web',1);
    INSERT INTO protections (org,repo,branch) VALUES ('acme','api','main');
    INSERT INTO rulesets (org,repo,id,branch) VALUES ('acme','web','main-guard','main');
  `);

  for (const user of ["olivia", "ada", "mark", "nina", "tess", "rob"]) {
    addOrgMember(db, user, "acme");
  }

  addOrgMember(db, "lena", "acme-labs");
  addTeamMember(db, "tess", "acme", "eng-web");
  addTeamMember(db, "rob", "acme", "release");

  const enterprise = { enterprise: "acme-corp" };
  const org = { org: "acme" };
  const acme = place(catalog, enterprise, org).key;
  const api = place(catalog, enterprise, org, { repo: "api" }).key;
  const web = place(catalog, enterprise, org, { repo: "web" }).key;
  for (const id of ["acme-corp", "other-corp"]) {
    setAssignment(
      db,
      `enterprise:${id}`,
      place(catalog, { enterprise: id }).key,
      "internal-repo:read",
    );
  }

  setAssignment(db, "erin", place(catalog, enterprise).key, "enterprise-owner");
  setAssignment(db, "olivia", acme, "owner");
  setAssignment(db, "org:acme", acme, "read");
  setAssignment(db, requireTeam(db, "acme", "eng"), api, "write");
  setAssignment(db, requireTeam(db, "acme", "eng-web"), web, "maintain");
  setAssignment(db, "ada", api, "admin");
  setAssignment(db, "carl", api, "read");
  setAssignment(db, "mark", api, "release-manager");
  const other = place(catalog, { enterprise: "other-corp" }, { org: "other" }, { repo: "api" });
  setAssignment(db, requireTeam(db, "other", "eng"), other.key, "write");
}
