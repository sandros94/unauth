import { configDefaults, defineConfig } from "vitest/config";

const NUXT_FIXTURE = "test/nuxt/*.e2e.test.ts";

export default defineConfig({
  test: {
    slowTestThreshold: 1000,
    coverage: {
      include: ["src/**/*.ts"],
    },
    projects: [
      {
        extends: true,
        test: {
          name: "unauth",
          include: ["test/**/*.test.ts"],
          exclude: [...configDefaults.exclude, NUXT_FIXTURE],
        },
      },
      {
        extends: true,
        test: {
          name: "nuxt-fixture",
          include: [NUXT_FIXTURE],
          testTimeout: 30_000,
          hookTimeout: 240_000,
        },
      },
    ],
  },
});
