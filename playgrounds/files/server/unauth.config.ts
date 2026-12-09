export default defineUnauthConfig({
  session: {
    store: () => filesSessionStore(),
  },
  authz: {
    statements: (subject, scope) => readStatements(subject, scope),
    grants: {
      bases: (user) => basesOf(user),
    },
  },
});
