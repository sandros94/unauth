import { createError, defineEventHandler } from "nuxt/server";
import { useAuthSession } from "../utils/session";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  if ("errHeaders" in event.res && event.res.errHeaders instanceof Headers)
    event.res.errHeaders.set("cache-control", "no-store");
  const origin = event.req.headers.get("origin");
  const site = event.req.headers.get("sec-fetch-site");
  if (origin !== event.url.origin || (site !== null && site !== "same-origin"))
    throw createError({ status: 403, message: "Sign out from this site." });

  await useAuthSession(event).clear();

  return { ok: true };
});
