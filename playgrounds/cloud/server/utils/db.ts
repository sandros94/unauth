import { DatabaseSync } from "node:sqlite";
import { useDatabase } from "nitro/database";
import { argon2Hash } from "unauth/argon2";
import { placeKey } from "unauth/z";
import { schema } from "../db/schema";
import {
  seedGroups,
  seedObjects,
  seedResources,
  seedRoles,
  seedSecrets,
  seedStatements,
} from "../db/seed";

export type CloudDb = ReturnType<typeof useDatabase>;

export type SqlParam = string | number | null;

export type Write = (sql: string, ...params: SqlParam[]) => number;

export function useDB(): Promise<CloudDb> {
  return (ready ??= setUp());
}

export async function inTransaction<T>(write: (run: Write) => T): Promise<T> {
  return transaction(await useDB(), write);
}

export async function useSqlite(): Promise<DatabaseSync> {
  return sqliteOf(await useDB());
}

export function parseStringArray(json: string): string[] {
  const parsed: unknown = JSON.parse(json);
  if (
    !Array.isArray(parsed) ||
    !parsed.every((entry): entry is string => typeof entry === "string")
  ) {
    throw new Error("A stored list is not a JSON array of strings.");
  }
  return parsed;
}

let ready: Promise<CloudDb> | undefined;

async function sqliteOf(db: CloudDb): Promise<DatabaseSync> {
  const sqlite = await db.getInstance();
  if (!(sqlite instanceof DatabaseSync)) throw new Error("The cloud database is not node:sqlite.");
  return sqlite;
}

async function transaction<T>(db: CloudDb, write: (run: Write) => T): Promise<T> {
  const sqlite = await sqliteOf(db);
  sqlite.exec("BEGIN IMMEDIATE");
  try {
    const result = write((sql, ...params) => Number(sqlite.prepare(sql).run(...params).changes));
    sqlite.exec("COMMIT");
    return result;
  } catch (error) {
    sqlite.exec("ROLLBACK");
    throw error;
  }
}

async function setUp(): Promise<CloudDb> {
  const db = useDatabase();
  await db.exec(schema);
  const { rows } = await db.sql<{
    rows: { count: number }[];
  }>`SELECT COUNT(*) AS count FROM resources`;
  const count = rows[0]?.count;
  if (count === undefined) throw new Error("SELECT COUNT(*) returned no row.");
  if (count === 0) await seed(db);
  return db;
}

async function seed(db: CloudDb): Promise<void> {
  const hashes: [string, string][] = [];
  for (const { name } of people) hashes.push([name, await argon2Hash("pw")]);
  const places = new Map<string, string>([["/", "/"]]);
  for (const [kind, id, , parent] of seedResources) {
    places.set(id, placeKey([[kind, id]], { under: places.get(parent ?? "/") }));
  }
  const placeOf = (id: string) => {
    const place = places.get(id);
    if (place === undefined) throw new Error(`The seed names no resource ${id}.`);
    return place;
  };
  await transaction(db, (run) => {
    for (const [name, hash] of hashes) {
      run(
        "INSERT INTO people (id, name, password_hash) VALUES (?, ?, ?)",
        `user:${name}`,
        name,
        hash,
      );
    }
    for (const [kind, id, name] of seedResources) {
      run(
        "INSERT INTO resources (id, kind, name, place) VALUES (?, ?, ?, ?)",
        id,
        kind,
        name,
        placeOf(id),
      );
    }
    for (const [id, name, at, members] of seedGroups) {
      run("INSERT INTO groups (id, name, place) VALUES (?, ?, ?)", id, name, placeOf(at));
      for (const member of members) {
        run("INSERT INTO memberships (group_id, member) VALUES (?, ?)", id, `user:${member}`);
      }
    }
    for (const [kind, subject, value, at] of seedStatements) {
      run(
        "INSERT INTO statements (kind, subject, value, place) VALUES (?, ?, ?, ?)",
        kind,
        subject,
        value,
        placeOf(at),
      );
    }
    for (const { name, entries } of seedRoles) {
      run("INSERT INTO roles (name, entries) VALUES (?, ?)", name, JSON.stringify(entries));
    }
    for (const [bucket, name, body] of seedObjects) {
      run("INSERT INTO objects (bucket_id, name, body) VALUES (?, ?, ?)", bucket, name, body);
    }
    for (const [secret, value] of seedSecrets) {
      run("INSERT INTO secret_values (secret_id, value) VALUES (?, ?)", secret, value);
    }
  });
}
