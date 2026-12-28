/// <reference types="node" />
// oxlint-disable-next-line import/no-nodejs-modules -- This standalone Node consumer uses in-memory SQLite.
import { DatabaseSync } from "node:sqlite";

export type Store = DatabaseSync;

export function createStore(): Store {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    CREATE TABLE memberships (
      member TEXT, team TEXT,
      PRIMARY KEY (member, team)
    ) STRICT;

    CREATE TABLE rules (
      kind TEXT NOT NULL CHECK (kind IN ('assign', 'deny', 'exclude')),
      subject TEXT NOT NULL,
      value TEXT NOT NULL,
      place TEXT NOT NULL,
      notBefore REAL,
      expiresAt REAL
    ) STRICT;
    CREATE INDEX rules_by_question ON rules (subject, place, value);

    CREATE TABLE indexed_catalog (declarations TEXT PRIMARY KEY) STRICT;
    CREATE TABLE paths (
      destination TEXT, value TEXT, steps TEXT,
      PRIMARY KEY (destination, value, steps)
    ) STRICT, WITHOUT ROWID;
  `);

  return db;
}
