import { fileURLToPath } from "node:url";

export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
  unauth: {
    endpoints: {
      session: { owner: "app", path: "/api/session" },
      logout: { owner: "app", path: "/logout" },
    },
  },
  compatibilityDate: "2026-10-01",

  runtimeConfig: {
    blogAdminPassword: "",
    unauth: { origin: "http://localhost:3000" },
    db: {
      dataDir:
        process.env.UNAUTH_TEST_SESSIONS === "1"
          ? "memory://"
          : fileURLToPath(new URL("./.data/pglite", import.meta.url)),
      migrations: fileURLToPath(new URL("./server/db/migrations", import.meta.url)),
    },
  },
});
