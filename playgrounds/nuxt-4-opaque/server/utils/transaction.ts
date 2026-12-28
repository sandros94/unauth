import { type RequestEvent, defineEventHandler } from "nuxt/server";

declare module "nuxt/schema" {
  interface RequestEventContext {
    transaction?: Transaction;
    sessionResponse?: { headers: Headers; context: Record<string, unknown> };
  }
}

export async function withTransaction<T>(
  event: RequestEvent,
  fn: (tx: Transaction) => Promise<T>,
): Promise<T> {
  // Isolate both the pending credential and its request-local handle until commit.
  const staged = { headers: new Headers(), context: {} };
  const result = await db.transaction(async (tx) => {
    event.context.transaction = tx;
    event.context.sessionResponse = staged;
    try {
      return await fn(tx);
    } finally {
      delete event.context.sessionResponse;
      delete event.context.transaction;
    }
  });
  for (const cookie of staged.headers.getSetCookie())
    event.res.headers.append("set-cookie", cookie);
  return result;
}

export function defineTransactionalHandler<T>(
  handler: (event: RequestEvent, tx: Transaction) => Promise<T>,
): ReturnType<typeof defineEventHandler<Promise<T>>> {
  return defineEventHandler((event) => withTransaction(event, (tx) => handler(event, tx)));
}
