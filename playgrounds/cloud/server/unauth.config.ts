export default defineUnauthConfig({
  authz: {
    statements: (subject, scope) => readSubjectStatements(subject, scope),
  },
});
