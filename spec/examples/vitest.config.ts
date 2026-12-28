import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    root: import.meta.dirname,
    include: ["platforms/*/walkthrough.ts", "storage/*.test.ts"],
  },
});
