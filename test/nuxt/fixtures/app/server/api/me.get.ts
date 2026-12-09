import { createError, defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const user = await requireUser(event);

  if (findPerson(user.id)?.disabled !== false) {
    await clearUserSession(event);
    throw createError({ status: 401, message: "This account was disabled" });
  }

  return { user };
});
