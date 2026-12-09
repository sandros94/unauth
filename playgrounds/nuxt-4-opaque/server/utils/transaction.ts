import { type RequestEvent, defineEventHandler } from "nuxt/server";

export function defineTransactionalHandler<T>(
  handler: (event: RequestEvent, tx: Transaction) => Promise<T>,
): ReturnType<typeof defineEventHandler<Promise<T>>> {
  return defineEventHandler((event) => withTransaction(event, (tx) => handler(event, tx)));
}
