import { defineUnauthConfig } from "unauth/nuxt/config";
import { BLOG } from "./blog";
import { findOrCreateUser, linkIdentity } from "./utils/accounts";
import { useAuthSession } from "./utils/session";
import { withTransaction } from "./utils/transaction";

export interface SessionAccount {
  id: string;
  name?: string;
}

export default defineUnauthConfig({
  authz: { catalog: BLOG },
  signIn: {
    providers: { github: true },
    async account({ identity, event }): Promise<{ user: SessionAccount }> {
      const { id } = await findOrCreateUser(event, identity);
      return { user: { id, name: identity.profile.login } };
    },
    async link({ user, identity, event }) {
      // The provider route already checked this handle against the sealed start.
      const { id } = await useAuthSession(event).record;
      return withTransaction(event, async () => {
        const session = useAuthSession(event);
        const current = await session.record;
        if (current.id !== id || current.data?.userId !== user.id) return false;
        await linkIdentity(event, user.id, identity);
        await session.rotate(undefined, { activity: true });
        return true;
      });
    },
  },
  session: {
    external: {
      async read(event) {
        const { id, data } = await useAuthSession(event).record;
        if (!data) return;
        return { id, user: { id: data.userId, name: data.name } };
      },
      async create(event, { user }: { user: SessionAccount }) {
        const session = useAuthSession(event);
        await session.clear();
        const record = await session.create({
          userId: user.id,
          ...(user.name ? { name: user.name } : {}),
          signedInAt: Date.now(),
        });
        return { id: record.id, userId: user.id, expiresAt: record.expiresAt };
      },
    },
  },
});
