export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",
  modules: ["unauth/nuxt"],
  unauth: { authz: "all" },
  nitro: { kv: { chatSessions: { driver: "memory" } } },
});
