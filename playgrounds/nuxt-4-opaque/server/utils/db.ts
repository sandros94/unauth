import { mkdirSync } from "node:fs";
import { type RequestEvent, useRuntimeConfig } from "nuxt/server";
import type { PgAsyncDatabase, PgAsyncTransaction } from "drizzle-orm/pg-core";
import { type PgliteDatabase, type PgliteQueryResultHKT, drizzle } from "drizzle-orm/pglite";
import { type Relations, relations } from "../db/relations";

export type Transaction = PgAsyncTransaction<PgliteQueryResultHKT, Relations>;
export type Db = PgAsyncDatabase<PgliteQueryResultHKT, Relations> | Transaction;

const { dataDir } = useRuntimeConfig().db;
mkdirSync(dataDir, { recursive: true });

export const db: PgliteDatabase<Relations> = drizzle({ connection: { dataDir }, relations });

export function useDB(event?: { readonly context?: object }): Db {
  const transaction = event?.context === undefined ? undefined : transactions.get(event.context);
  return transaction ?? db;
}

export function withTransaction<T>(
  event: RequestEvent,
  fn: (tx: Transaction) => Promise<T>,
): Promise<T> {
  return db.transaction(async (tx) => {
    transactions.set(event.context, tx);
    try {
      return await fn(tx);
    } finally {
      transactions.delete(event.context);
    }
  });
}

const transactions = new WeakMap<object, Transaction>();
