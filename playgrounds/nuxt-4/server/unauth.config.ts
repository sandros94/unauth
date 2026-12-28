import { defineUnauthConfig } from "unauth/nuxt/config";

import { findOrCreateUser, linkIdentity } from "./utils/accounts";
import { BLOG_CATALOG, readBlogEvidence } from "./utils/blog";

export default defineUnauthConfig({
  signIn: {
    providers: { github: true },
    async account(_event, identity, { authz }) {
      const { id } = await findOrCreateUser(identity);
      const grants = authz.issue(await readBlogEvidence(id));
      return { user: { id, name: identity.profile.login }, grants };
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
    catalog: BLOG_CATALOG,
    async public(_event, { session, authz }) {
      const current = await session.read();
      if (!current?.grants) return;

      const access = authz.with({ subject: current.user.id, grants: current.grants });
      const decisions = BLOG_CATALOG.permissions.flatMap((permission) => {
        const allowed = access.can(permission);
        return allowed === undefined ? [] : [{ permission, allowed }];
      });

      return { decisions };
    },
  },
});
