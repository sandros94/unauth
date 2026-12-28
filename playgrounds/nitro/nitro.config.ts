import { defineConfig } from "nitro";

export default defineConfig({
  serverDir: "./server",

  modules: ["unauth/nitro"],
  runtimeConfig: { unauth: { origin: "http://127.0.0.1:3000" } },

  features: { websocket: true },

  experimental: { database: true },
  database: {
    default: { connector: "node-sqlite", options: { name: "accounts" } },
  },
});
