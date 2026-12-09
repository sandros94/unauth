export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",

  modules: ["nuxt-auth-utils", "unauth/nuxt"],

  unauth: {
    session: { kind: "external" },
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
    session: { maxAge: 60 * 60 * 8 },
  },

  nitro: {
    experimental: { database: true },
    database: {
      default: { connector: "node-sqlite", options: { name: "blog" } },
    },
  },
});
