import { DatabaseSync, type SQLOutputValue } from "node:sqlite";
import { useDatabase } from "nitro/database";
import { schema } from "../db/schema";

export type BlogDb = ReturnType<typeof useDatabase>;

export type SqlParam = string | number | null;

export interface Run {
  write: (sql: string, ...params: SqlParam[]) => number;
  read: (sql: string, ...params: SqlParam[]) => Record<string, SQLOutputValue>[];
}

export function useDB(): Promise<BlogDb> {
  return (ready ??= setUp());
}

export async function inTransaction<T>(work: (run: Run) => T): Promise<T> {
  return transaction(await useDB(), work);
}

let ready: Promise<BlogDb> | undefined;

async function transaction<T>(db: BlogDb, work: (run: Run) => T): Promise<T> {
  const sqlite = await db.getInstance();
  if (!(sqlite instanceof DatabaseSync)) throw new Error("The database is not node:sqlite.");
  sqlite.exec("BEGIN IMMEDIATE");
  try {
    const result = work({
      write: (sql, ...params) => Number(sqlite.prepare(sql).run(...params).changes),
      read: (sql, ...params) => sqlite.prepare(sql).all(...params),
    });
    sqlite.exec("COMMIT");
    return result;
  } catch (error) {
    sqlite.exec("ROLLBACK");
    throw error;
  }
}

async function setUp(): Promise<BlogDb> {
  const db = useDatabase();
  await db.exec(schema);
  const { rows } = await db.sql<{
    rows: { count: number }[];
  }>`SELECT COUNT(*) AS count FROM people`;
  const count = rows[0]?.count;
  if (count === undefined) throw new Error("SELECT COUNT(*) returned no row.");
  if (count === 0) await seed(db);
  return db;
}

async function seed(db: BlogDb): Promise<void> {
  const hashes: [string, string][] = [];
  for (const { name } of people) hashes.push([name, await hashPassword("pw")]);
  await transaction(db, ({ write }) => {
    for (const [name, hash] of hashes) {
      write(
        "INSERT INTO people (id, name, password_hash) VALUES (?, ?, ?)",
        `user:${name}`,
        name,
        hash,
      );
    }
    for (const { name, role } of people) {
      write(
        "INSERT INTO statements (kind, subject, value, place) VALUES ('assign', ?, ?, '/')",
        `user:${name}`,
        role,
      );
    }
    for (const [id, title, author, status] of seedPosts) {
      write(
        "INSERT INTO posts (id, title, author, status, created_at) VALUES (?, ?, ?, ?, ?)",
        id,
        title,
        author,
        status,
        0,
      );
    }
  });
}

const seedPosts: [id: string, title: string, author: string, status: string][] = [
  ["welcome", "Welcome to the blog", "admin", "published"],
  ["roadmap", "What comes next", "erin", "draft"],
];
