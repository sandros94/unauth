export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
  unauth: { authz: "all" },
  compatibilityDate: "2026-10-01",
});
