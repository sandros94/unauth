import { defineUnauthConfig } from "unauth/nuxt/config";
import { catalog, ADMIN, ADMIN_ACTIONS } from "../shared/catalog";
import { evidence, readAdmin } from "./utils/policy";

export default defineUnauthConfig<{ name: string; member: boolean }>()({
  session: { maxAge: "5m", public: ({ user }) => ({ name: user.name }) },
  authz: {
    catalog,
    async public(_event, { session, authz }) {
      const current = await session.read();
      if (!current) return;
      const { name } = current.user;
      const { facts, member } = await readAdmin(name);
      const { can } = authz.with(evidence(name, facts));
      return {
        subject: `user:${name}`,
        grants: current.grants,
        decisions: ADMIN_ACTIONS.map((permission) => ({
          permission,
          place: ADMIN,
          allowed: member && can(permission, ADMIN),
        })),
      };
    },
  },
});
