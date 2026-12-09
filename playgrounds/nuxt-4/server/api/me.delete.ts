import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const user = await requireUser(event);

  await deleteUser(user.id);
  await clearUserSession(event);
});
