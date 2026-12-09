import { fileURLToPath } from "node:url";

const sessions = {
  driver: "fs",
  base: fileURLToPath(new URL("./.data/sessions", import.meta.url)),
};

export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",

  modules: ["unauth/nuxt", "nuxt-pglite"],

  unauth: {
    origin: "http://localhost:4104",
    session: { kind: "opaque", name: "files", maxAge: "7D", idle: "1D" },
    authz: {
      catalog: {
        permissions: [
          "file:read",
          "file:comment",
          "file:write",
          "file:share",
          "folder:create",
          "drive:create",
          "drive:manage",
          "member:manage",
          "billing:read",
        ],
        implies: {
          "file:comment": ["file:read"],
          "file:write": ["file:comment"],
          "file:share": ["file:write"],
        },
        presets: {
          "viewer": ["file:read"],
          "commenter": ["file:comment"],
          "editor": ["file:write", "folder:create"],
          "manager": ["editor", "file:share", "drive:manage"],
          "org-admin": ["member:manage", "drive:create", "billing:read"],
          "billing": ["billing:read"],
        },
        places: {
          "/": ["org"],
          "org": ["area", "drive"],
          "drive": ["folder", "file"],
          "folder": ["folder", "file"],
        },
      },
      grants: { omit: ["presets"], maxAge: "5m", clockTolerance: 5 },
    },
  },

  pglite: {
    server: { options: { dataDir: ".data/pglite" } },
    socket: false,
  },

  runtimeConfig: {
    files: {
      migrations: fileURLToPath(new URL("./server/db/migrations", import.meta.url)),
    },
  },

  nitro: {
    storage: { sessions },
    devStorage: { sessions },
  },
});
