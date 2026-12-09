const next = process.env.CLOUD_CATALOG === "next";

export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",

  modules: ["unauth/nuxt"],

  unauth: {
    origin: "http://localhost:3000",
    session: { maxAge: "8h", rolling: "1h" },
    authz: {
      catalog: {
        permissions: [
          "resource:read",
          "resource:move",
          "bucket:read",
          "bucket:write",
          ...(next ? ["bucket:delete"] : []),
          "object:read",
          "build:run",
          "service:deploy",
          "secret:access",
          "project:delete",
          "access:manage",
          "role:manage",
        ],
        implies: { "bucket:write": ["bucket:read"] },
        presets: {
          viewer: ["*:read"],
          editor: ["viewer", "bucket:write", "build:run", "service:deploy", "secret:access"],
          deployer: ["resource:read", "build:run", "service:deploy"],
          operator: ["*", "-access:manage", "-role:manage"],
          owner: ["*"],
        },
        places: {
          "/": ["org"],
          "org": ["folder", "project"],
          "folder": ["folder", "project"],
          "project": ["bucket", "service", "secret"],
        },
      },
    },
  },

  nitro: {
    experimental: { database: true },
    database: {
      default: { connector: "node-sqlite", options: { name: "cloud" } },
    },
  },
});
