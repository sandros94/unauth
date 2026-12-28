import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

import { useRuntimeConfig } from "nuxt/server";

import type { catalog } from "#unauth/catalog";

const PEOPLE = [
  ["admin", "admin"],
  ["erin", "editor"],
  ["alex", "author"],
  ["rose", "reader"],
] as const satisfies readonly [string, keyof typeof catalog.roles][];

let blog: ReturnType<typeof openBlog> | undefined;

export function useBlog() {
  return (blog ??= openBlog());
}

/** Keep the permission check and operation synchronous on this connection. */
export function inTransaction<T extends Record<string, unknown> | void>(
  db: DatabaseSync,
  mode: "read" | "write",
  work: () => T,
): T {
  db.exec(mode === "write" ? "BEGIN IMMEDIATE" : "BEGIN");

  try {
    const result = work();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

async function openBlog() {
  const { blogPath } = useRuntimeConfig();
  if (blogPath !== ":memory:") mkdirSync(dirname(blogPath), { recursive: true });
  const db = new DatabaseSync(blogPath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS people (
      id TEXT PRIMARY KEY,
      name TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS statements (
      subject TEXT PRIMARY KEY REFERENCES people(id),
      role TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS posts (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      author TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published'))
    ) STRICT;
  `);

  const dummyHash = await hashPassword(crypto.randomUUID());
  if (!db.prepare("SELECT 1 FROM people LIMIT 1").get()) {
    const hashes = await Promise.all(PEOPLE.map(() => hashPassword("pw")));

    inTransaction(db, "write", () => {
      if (db.prepare("SELECT 1 FROM people LIMIT 1").get()) return;
      const addPerson = db.prepare("INSERT INTO people (id, name, password_hash) VALUES (?, ?, ?)");
      const assign = db.prepare("INSERT INTO statements (subject, role) VALUES (?, ?)");

      for (const [index, [name, role]] of PEOPLE.entries()) {
        addPerson.run(`user:${name}`, name, hashes[index]!);
        assign.run(`user:${name}`, role);
      }

      db.exec(`INSERT INTO posts (id, title, author, status) VALUES
        ('welcome', 'Welcome to the blog', 'admin', 'published'),
        ('roadmap', 'What comes next', 'erin', 'draft')`);
    });
  }

  return { db, dummyHash };
}
