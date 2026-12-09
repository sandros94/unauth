import { fileURLToPath } from "node:url";

export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",

  modules: ["unauth/nuxt"],

  unauth: {
    origin: "http://localhost:3000",
    signIn: { providers: { github: true } },
    session: { kind: "opaque", maxAge: "30D", idle: "7D" },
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
    },
  },

  runtimeConfig: {
    db: {
      dataDir: fileURLToPath(new URL("./.data/pglite", import.meta.url)),
      migrations: fileURLToPath(new URL("./server/db/migrations", import.meta.url)),
    },
  },
});
