import { useKV } from "nitro/kv";
import type { SessionContents } from "unauth/nitro/runtime";
import { defineUnauthConfig } from "unauth/nuxt/config";
import { kvSessionStore } from "unauth/session";

import { CHAT, MODERATION } from "../shared/utils/chat";

interface Account {
  id: string;
}

export default defineUnauthConfig<Account>()({
  session: {
    name: "chat",
    maxAge: "8h",
    store: kvSessionStore<SessionContents<Account, unknown>>({
      get: <T>(key: string) => useKV("chatSessions").getItem<T>(key),
      async set(key, value, options) {
        const sessions = useKV("chatSessions");
        if (value === null) await sessions.removeItem(key);
        else if (typeof value === "object") await sessions.setItem(key, value, options);
        else throw new TypeError("Expected a session record.");
      },
    }),
    public: ({ user }) => ({ id: user.id }),
  },
  authz: {
    catalog: {
      permissions: [...CHAT, ...MODERATION],
      implies: {
        "message:read": ["channel:view"],
        "message:send": ["message:read"],
        "thread:send": ["message:read"],
        "reaction:add": ["message:read"],
      },
      roles: {
        member: ["message:read", "message:send", "thread:send", "reaction:add"],
        moderator: ["member", "member:kick", "member:timeout", "channel:manage"],
        admin: ["*"],
      },
      places: {
        "/": ["server"],
        "server": ["category", "channel"],
        "category": ["channel"],
        "channel": ["thread"],
      },
    },
  },
});
