export default defineUnauthConfig({
  signIn: {
    account: async (identity, event) => {
      const { id } = await findOrCreateUser(event, identity);
      return { id, ...(identity.name ? { name: identity.name } : {}) };
    },
    link: (user, identity, event) =>
      withTransaction(event, async () => {
        await linkIdentity(event, user.id, identity);
        await rotateUserSession(event);
      }),
  },
  session: {
    store: (event) => drizzleSessionStore(event),
  },
  authz: {
    statements: (subject, scope, event) => readStatements(event, subject, scope),
  },
});
