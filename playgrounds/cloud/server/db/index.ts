import { DatabaseSync } from "node:sqlite";
import { seedGroups, seedObjects, seedResources, seedSecrets, seedStatements } from "./seed";

export const GROUPS = seedGroups.map(([id]) => id);
export const db = new DatabaseSync(":memory:");

db.exec(`
  PRAGMA foreign_keys = ON;
  CREATE TABLE resources(id TEXT PRIMARY KEY, kind TEXT NOT NULL, place TEXT UNIQUE NOT NULL);
  INSERT INTO resources VALUES ('/', 'root', '/');
  CREATE TABLE roles(name TEXT PRIMARY KEY, entries TEXT NOT NULL);
  INSERT INTO roles VALUES ('release-manager', '["deployer","bucket:read"]');
  CREATE TABLE memberships(member TEXT, team TEXT, PRIMARY KEY(member,team));
  CREATE TABLE rules(
    resource TEXT REFERENCES resources(id) ON DELETE CASCADE,
    subject TEXT, value TEXT, kind TEXT, expiresAt REAL,
    PRIMARY KEY(resource,subject,value,kind)
  );
  CREATE TABLE objects(
    bucket TEXT REFERENCES resources(id) ON DELETE CASCADE,
    name TEXT, body TEXT NOT NULL, PRIMARY KEY(bucket,name)
  );
  CREATE TABLE secrets(id TEXT PRIMARY KEY REFERENCES resources(id) ON DELETE CASCADE, value TEXT NOT NULL);
  CREATE TABLE operations(
    id INTEGER PRIMARY KEY, resource TEXT REFERENCES resources(id) ON DELETE CASCADE,
    actor TEXT NOT NULL, operation TEXT NOT NULL, at INTEGER NOT NULL
  );
  CREATE INDEX history ON operations(resource,id);
`);

const places = new Map<string, string>();
for (const [kind, id, parent] of seedResources) {
  const place = `${parent ? places.get(parent) : ""}/${kind}=${id}`;
  places.set(id, place);
  db.prepare("INSERT INTO resources VALUES (?,?,?)").run(id, kind, place);
}

for (const [team, members] of seedGroups) {
  for (const name of members)
    db.prepare("INSERT INTO memberships VALUES (?,?)").run(`user:${name}`, team);
}

for (const [kind, subject, value, resource] of seedStatements) {
  db.prepare("INSERT INTO rules VALUES (?,?,?,?,NULL)").run(resource, subject, value, kind);
}

for (const object of seedObjects) db.prepare("INSERT INTO objects VALUES (?,?,?)").run(...object);
for (const secret of seedSecrets) db.prepare("INSERT INTO secrets VALUES (?,?)").run(...secret);
