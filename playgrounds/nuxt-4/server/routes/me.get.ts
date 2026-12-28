import { createError, defineEventHandler } from "nuxt/server";
import { sessionPublic } from "#unauth/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("Cache-Control", "no-store");
  const view = await sessionPublic(event);
  if (!view.signedIn) throw createError({ status: 401, message: "Sign in first" });
  const identities = await listIdentities(view.user.userId);
  return { ...view.user, identities };
});
