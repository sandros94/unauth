export default defineUnauthConfig({
  session: {
    store: () => chatSessionStore(),
  },
  authz: {
    statements: (subject, scope, event) => statementsOf(event, subject, scope),
    grants: {
      bases: (user, event) => basesOf(event, user.id),
    },
  },
});
