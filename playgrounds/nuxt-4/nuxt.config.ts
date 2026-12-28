export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
  unauth: {
    authz: "all",
    endpoints: {
      session: { owner: "app", path: "/api/session" },
      logout: { owner: "app", path: "/logout" },
    },
  },
  compatibilityDate: "2026-10-01",

  $test: {
    nitro: {
      preset: "node-listener",
      output: { dir: "test/.output" },
      database: { default: { connector: "node-sqlite", options: { name: ":memory:" } } },
    },
  },

  runtimeConfig: {
    unauth: {
      origin: "http://localhost:3000",
    },
  },

  nitro: {
    experimental: { websocket: true, database: true },
    database: {
      default: { connector: "node-sqlite", options: { name: "accounts" } },
    },
  },
});
