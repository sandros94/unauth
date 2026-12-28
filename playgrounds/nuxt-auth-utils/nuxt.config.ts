import { fileURLToPath } from "node:url";

export default defineNuxtConfig({
  modules: ["nuxt-auth-utils", "unauth/nuxt"],
  compatibilityDate: "2026-10-01",
  unauth: { authz: "all" },
  runtimeConfig: {
    session: { maxAge: 8 * 60 * 60 },
    blogPath: fileURLToPath(new URL("./.data/flat-blog.sqlite", import.meta.url)),
  },
});
