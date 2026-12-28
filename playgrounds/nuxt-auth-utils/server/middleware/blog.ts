import { assertBodySize, defineMiddleware } from "nitro/h3";
import { createError } from "nuxt/server";

export default defineMiddleware((event) => {
  const { req, res, url } = event;
  if (url.pathname.startsWith("/_nuxt/")) return;
  res.headers.set("cache-control", "no-store");
  res.errHeaders.set("cache-control", "no-store");
  if (req.method === "GET" || req.method === "HEAD") return;

  const site = req.headers.get("sec-fetch-site");
  if (req.headers.get("origin") !== url.origin || (site !== null && site !== "same-origin")) {
    throw createError({ status: 403, message: "Make changes from the blog page." });
  }

  assertBodySize(event, 4096);
});
