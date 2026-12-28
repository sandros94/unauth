// oxlint-disable-next-line import/no-nodejs-modules -- These in-memory walkthroughs run in Node, outside the portable library.
import { DatabaseSync } from "node:sqlite";

import type { H3Event } from "h3";

export type Database = DatabaseSync;

declare module "h3" {
  interface H3EventContext {
    db?: Database;
  }
}

export function createDatabase(): Database {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY) STRICT;
    CREATE TABLE logins (
      hash TEXT PRIMARY KEY,
      subject TEXT NOT NULL REFERENCES users(id),
      expiresAt INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE sessions (
      hash TEXT PRIMARY KEY,
      subject TEXT NOT NULL REFERENCES users(id),
      expiresAt INTEGER NOT NULL,
      grants TEXT
    ) STRICT;
  `);

  return db;
}

export function useDB(event: H3Event): Database {
  const db = event.context.db;
  if (!db) throw new Error("This request has no database.");
  return db;
}

/** Never yield the shared connection between a permission check and its write. */
export function transaction<T>(
  db: Database,
  run: () => T extends PromiseLike<unknown> ? never : T,
): T {
  db.exec("BEGIN IMMEDIATE");

  try {
    const result = run();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    if (db.isTransaction) db.exec("ROLLBACK");
    throw error;
  }
}
