import type { Transaction } from "@electric-sql/pglite";

export type Tx = Pick<Transaction, "query">;

export async function sql<T>(text: string, params: unknown[] = []): Promise<T[]> {
  const pg = await usePGlite();
  const { rows } = await pg.query<T>(text, params);
  return rows;
}

export async function inTransaction<T>(run: (tx: Tx) => Promise<T>): Promise<T> {
  const pg = await usePGlite();
  return pg.transaction((tx) => run(tx));
}

export function seconds(): number {
  return Math.floor(Date.now() / 1000);
}
