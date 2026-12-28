import { defineEventHandler } from "nuxt/server";
import { authz, sessionPublic } from "#unauth/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("Cache-Control", "no-store");
  const view = await sessionPublic(event);
  if (!view.signedIn) return view;

  const linked = await listIdentities(view.user.userId);
  const identities = linked.map(({ provider, subject, name }) => ({ provider, subject, name }));
  const access = await authz.public(event);
  return { signedIn: true, user: { ...view.user, identities }, access };
});
