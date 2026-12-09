import { getCookie, useRuntimeConfig } from "nuxt/server";

export default defineUnauthConfig({
  session: {
    user: async (event) => {
      if (getCookie(event, useRuntimeConfig().session.name ?? "") === undefined) return undefined;
      const { user } = await getUserSession(event);
      return user;
    },
  },
  authz: {
    statements: async (subject, { at }) => ({ statements: await statementsOf(subject, { at }) }),
  },
});
