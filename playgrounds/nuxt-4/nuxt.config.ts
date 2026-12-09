export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",

  modules: ["unauth/nuxt"],

  unauth: {
    origin: "http://localhost:3000",
    signIn: { providers: { github: true } },
    session: { maxAge: "1h", rolling: "15m" },
    authz: {
      catalog: {
        permissions: ["post:read", "post:draft", "post:publish", "user:list", "user:manage"],
        presets: {
          reader: ["post:read"],
          author: ["reader", "post:draft"],
          editor: ["author", "post:publish"],
          admin: ["*"],
        },
        places: false,
      },
      grants: { clockTolerance: 60 },
    },
  },

  nitro: {
    experimental: { websocket: true, database: true },
    database: {
      default: { connector: "node-sqlite", options: { name: "accounts" } },
    },
  },
});
