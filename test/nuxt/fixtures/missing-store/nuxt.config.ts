export default defineNuxtConfig({
  compatibilityDate: "2026-11-01",
  devtools: { enabled: false },
  modules: ["unauth/nuxt"],
  unauth: {
    origin: "http://localhost:3000",
    session: { kind: "opaque", maxAge: "30D" },
  },
});
