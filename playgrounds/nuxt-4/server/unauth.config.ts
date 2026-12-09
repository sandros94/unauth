export default defineUnauthConfig({
  signIn: {
    account: async (identity) => {
      const { id } = await findOrCreateUser(identity);
      return { id, ...(identity.name ? { name: identity.name } : {}) };
    },
    link: (user, identity) => linkIdentity(user.id, identity),
  },
  authz: {
    statements: async (subject, { at }) => ({ statements: await statementsOf(subject, { at }) }),
  },
});
