import { assertBodySize } from "nitro/h3";
import { createError, readBody, type RequestEvent } from "nuxt/server";

export function privateResponse(event: RequestEvent) {
  event.res.headers.set("cache-control", "no-store");
  if ("errHeaders" in event.res && event.res.errHeaders instanceof Headers)
    event.res.errHeaders.set("cache-control", "no-store");
}

export async function readCommand(event: RequestEvent) {
  const site = event.req.headers.get("sec-fetch-site");
  if (
    event.req.headers.get("origin") !== event.url.origin ||
    (site !== null && site !== "same-origin")
  )
    throw createError({ status: 403, message: "Make changes from the chat page." });

  assertBodySize(event, 8192);
  const body: unknown = await readBody(event);
  if (!body || typeof body !== "object" || Array.isArray(body)) throw invalidCommand();

  return body as Record<string, unknown>;
}

export function invalidCommand() {
  return createError({ status: 400, message: "Check the fields and try again." });
}

export function unavailable() {
  return createError({ status: 404, message: "This conversation or server is unavailable." });
}
