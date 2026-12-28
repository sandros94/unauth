export default defineNuxtConfig({
  modules: ["unauth/nuxt"],
  compatibilityDate: "2026-10-01",
  runtimeConfig: { unauth: { origin: "http://localhost:3000" } },
});
