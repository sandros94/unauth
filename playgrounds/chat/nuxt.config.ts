import { fileURLToPath } from "node:url";

const data = (name: string) => ({
  driver: "fs",
  base: fileURLToPath(new URL(`./.data/${name}`, import.meta.url)),
});

export default defineNuxtConfig({
  compatibilityDate: "2026-10-01",

  modules: ["unauth/nuxt"],

  unauth: {
    origin: "http://localhost:4102",
    session: { kind: "opaque", name: "chat", maxAge: "7D", idle: "1D" },
    authz: {
      catalog: {
        permissions: [
          "channel:view",
          "message:read",
          "message:send",
          "reaction:add",
          "thread:send",
          "member:kick",
          "member:timeout",
          "role:manage",
          "channel:manage",
        ],
        implies: {
          "message:read": ["channel:view"],
          "message:send": ["message:read"],
          "reaction:add": ["message:read"],
          "thread:send": ["message:read"],
        },
        presets: {
          member: ["message:send", "reaction:add", "thread:send"],
          mod: ["member", "member:kick", "member:timeout", "channel:manage"],
          admin: ["*"],
        },
        places: {
          "/": ["server"],
          "server": ["category", "channel"],
          "category": ["channel"],
          "channel": ["thread"],
        },
      },
      grants: { omit: ["presets"], maxAge: "5m", clockTolerance: 5 },
    },
  },

  nitro: {
    kv: { chat: data("chat"), sessions: data("sessions") },
  },
});
