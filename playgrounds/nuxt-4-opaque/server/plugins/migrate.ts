import { definePlugin } from "nitro";
import { useRuntimeConfig } from "nuxt/server";
import { migrate } from "drizzle-orm/pglite/migrator";

export default definePlugin((nitroApp) => {
  const config = useRuntimeConfig();
  const ready = migrate(db, { migrationsFolder: config.db.migrations }).then(() =>
    seedBlogAdmin(config.blogAdminPassword),
  );
  nitroApp.hooks.hook("request", async () => {
    await ready;
  });
});
