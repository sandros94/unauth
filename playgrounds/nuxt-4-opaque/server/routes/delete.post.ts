import { sessionRequire } from "#unauth/server";
import { useAuthSession } from "../utils/session";

export default defineTransactionalHandler(async (event) => {
  const { user } = await sessionRequire(event);
  await revokeSessions(event, user.id);
  await deleteUser(event, user.id);
  await useAuthSession(event).clear();

  return { ok: true };
});
