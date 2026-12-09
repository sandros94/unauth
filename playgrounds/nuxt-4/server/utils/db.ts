import { DatabaseSync, type SQLOutputValue } from "node:sqlite";
import { useDatabase } from "nitro/database";
import { argon2Hash } from "unauth/argon2";

export type DB = ReturnType<typeof useDatabase>;

export type SqlParam = string | number | null;

export interface Run {
  write: (sql: string, ...params: SqlParam[]) => number;
  read: (sql: string, ...params: SqlParam[]) => Record<string, SQLOutputValue>[];
}

export function useDB(): Promise<DB> {
  return (ready ??= setUp());
}

export async function inTransaction<T>(work: (run: Run) => T): Promise<T> {
  return transaction(await useDB(), work);
}

let ready: Promise<DB> | undefined;

async function transaction<T>(db: DB, work: (run: Run) => T): Promise<T> {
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

async function setUp(): Promise<DB> {
  const db = useDatabase();
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS identities (
      provider TEXT NOT NULL,
      subject TEXT NOT NULL,
      user_id TEXT NOT NULL REFERENCES users(id),
      name TEXT,
      email TEXT,
      linked_at INTEGER NOT NULL,
      PRIMARY KEY (provider, subject)
    );
    CREATE TABLE IF NOT EXISTS credentials (
      user_id TEXT PRIMARY KEY REFERENCES users(id),
      password_hash TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS statements (
      kind TEXT NOT NULL,
      subject TEXT NOT NULL,
      value TEXT NOT NULL,
      place TEXT NOT NULL DEFAULT '/',
      expires_at INTEGER,
      PRIMARY KEY (kind, subject, value, place)
    );
    CREATE TABLE IF NOT EXISTS posts (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      author TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
  `);
  const { rows } = await db.sql<{ rows: { count: number }[] }>`SELECT COUNT(*) AS count FROM users`;
  const count = rows[0]?.count;
  if (count === undefined) throw new Error("SELECT COUNT(*) returned no row.");
  if (count === 0) await seedAdmin(db);
  return db;
}

async function seedAdmin(db: DB): Promise<void> {
  const id = crypto.randomUUID();
  const now = Date.now();
  const passwordHash = await argon2Hash("pw");
  await transaction(db, ({ write }) => {
    write("INSERT INTO users (id, created_at) VALUES (?, ?)", id, now);
    write(
      "INSERT INTO identities (provider, subject, user_id, linked_at) VALUES ('password', 'admin', ?, ?)",
      id,
      now,
    );
    write(
      "INSERT INTO credentials (user_id, password_hash, updated_at) VALUES (?, ?, ?)",
      id,
      passwordHash,
      now,
    );
    write(
      "INSERT INTO statements (kind, subject, value, place) VALUES ('assign', ?, 'admin', '/')",
      id,
    );
  });
}
