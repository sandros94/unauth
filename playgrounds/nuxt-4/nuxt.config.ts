export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",

  unauth: {
    origin: "http://localhost:3000",
  },

  nitro: {
    experimental: { websocket: true, database: true },
    database: {
      default: { connector: "node-sqlite", options: { name: "accounts" } },
    },
  },
});
