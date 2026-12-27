import { createError, defineEventHandler } from "nuxt/server";
import { sessionClear } from "#unauth/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const origin = event.req.headers.get("origin");
  const site = event.req.headers.get("sec-fetch-site");
  if (origin !== event.url.origin || (site !== null && site !== "same-origin"))
    throw createError({ status: 403, message: "Sign out from this site." });

  await sessionClear(event);
  return { ok: true };
});
