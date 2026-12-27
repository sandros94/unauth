export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
  // The page uses its own profile and sign-out routes.
  unauth: { endpoints: false },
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
