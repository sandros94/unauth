export default defineUnauthConfig({
  authz: {
    statements: (subject) => ({ statements: statementsOf(subject) }),
  },
});
