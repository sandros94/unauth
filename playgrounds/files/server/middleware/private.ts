import { createError, defineEventHandler } from "nuxt/server";

export default defineEventHandler((event) => {
  event.res.headers.set("cache-control", "no-store");
  if ("errHeaders" in event.res && event.res.errHeaders instanceof Headers)
    event.res.errHeaders.set("cache-control", "no-store");
  if (event.req.method !== "POST") return;
  const site = event.req.headers.get("sec-fetch-site");
  if (
    event.req.headers.get("origin") !== event.url.origin ||
    (site !== null && site !== "same-origin")
  )
    throw createError({ status: 403, message: "Submit this form from Files." });
  if (event.url.pathname === "/api/_unauth/logout") return;
  if (event.req.headers.get("content-type")?.split(";")[0] !== "application/json")
    throw createError({ status: 415, message: "Send JSON." });
  const size = Number(event.req.headers.get("content-length"));
  if (!Number.isSafeInteger(size) || size <= 0 || size > 32768)
    throw createError({
      status: 413,
      message: "Send a body of 1 to 32768 bytes with a content length.",
    });
});
