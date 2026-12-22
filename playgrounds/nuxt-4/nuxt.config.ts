export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",

  $test: {
    nitro: {
      preset: "node-listener",
      output: { dir: "test/.output" },
      database: { default: { connector: "node-sqlite", options: { name: ":memory:" } } },
    },
  },

  runtimeConfig: {
    github: {
      clientId: "",
      clientSecret: "",
    },
    public: {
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
