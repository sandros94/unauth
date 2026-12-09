export default defineNuxtConfig({
  compatibilityDate: "2026-11-01",
  devtools: { enabled: false },
  modules: ["unauth/nuxt"],
  unauth: {
    origin: "http://localhost:3000",
    session: { maxAge: "1h", rolling: "15m" },
    authz: {
      catalog: {
        permissions: ["post:read", "post:publish", "user:manage"],
        presets: {
          reader: ["post:read"],
          editor: ["reader", "post:publish"],
          admin: ["*"],
        },
        places: false,
      },
    },
  },
});
