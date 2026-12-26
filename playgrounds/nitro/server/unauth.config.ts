import { defineUnauthConfig } from "unauth/nitro/config";

import { findOrCreateUser, linkIdentity } from "./utils/accounts.ts";
import { notebookCatalog, openNotebook } from "./utils/session.ts";

export default defineUnauthConfig({
  signIn: {
    providers: { github: true },
    async account(_event, identity, { authz }) {
      const { id } = await findOrCreateUser(identity);
      return openNotebook(authz, { id, name: identity.profile.login }, "personal");
    },
    link(_event, { user, identity }) {
      return linkIdentity(user.id, identity);
    },
  },
  session: {
    maxAge: "8h",
    token: { maxAge: "1h", rolling: "15m" },
    public({ user }) {
      return { name: user.name };
    },
  },
  authz: {
    catalog: notebookCatalog,
    resolve: {
      async subjectWithEvidence(_event, { session }) {
        const { user, grants } = await session.require();
        if (!grants) throw new Error("Missing notebook grants.");
        return { subject: user.id, grants };
      },
    },
  },
});
