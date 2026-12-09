import { createError, getRouterParams } from "nuxt/server";

export default defineTransactionalHandler(async (event) => {
  const key = await sessionKey(event);
  if (!key) throw createError({ status: 401, message: "Sign in first." });
  const { provider, subject } = getRouterParams(event, { decode: true });

  await unlinkIdentity(event, key, { provider: provider!, subject: subject! });
  await rotateUserSession(event);
});
