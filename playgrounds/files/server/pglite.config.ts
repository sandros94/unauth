import { useRuntimeConfig } from "nuxt/server";
import { applyMigrations } from "nuxt-pglite/migrations";
import { seedIfEmpty } from "./db/seed";

export default definePGliteServerConfig({
  init: async (pg) => {
    await applyMigrations(pg, useRuntimeConfig().files.migrations);
    await seedIfEmpty(pg);
  },
});
