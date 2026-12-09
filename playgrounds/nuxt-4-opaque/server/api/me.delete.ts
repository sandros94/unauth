export default defineTransactionalHandler(async (event) => {
  const user = await requireUser(event);

  await revokeSessions(event, user.id);
  await deleteUser(event, user.id);
  await clearUserSession(event);
});
