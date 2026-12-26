import { defineUnauthConfig } from "unauth/nuxt/config";
import { findOrCreateUser, linkIdentity } from "./utils/accounts";

export default defineUnauthConfig({
  signIn: {
    providers: { github: true },
    async account(_event, identity) {
      const { id } = await findOrCreateUser(identity);
      return { user: { id, name: identity.profile.login } };
    },
    link(_event, { user, identity }) {
      return linkIdentity(user.id, identity);
    },
  },
  session: {
    maxAge: "8h",
    token: { maxAge: "1h", rolling: "15m" },
    public({ user }) {
      return { userId: user.id, name: user.name };
    },
  },
  authz: {
    catalog: {
      permissions: ["draft:read", "draft:share"],
      roles: { author: ["draft:read", "draft:share"], reviewer: ["draft:read"] },
      places: { "/": ["draft"] },
    },
  },
});
