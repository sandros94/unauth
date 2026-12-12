import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const user = await requireUser(event);
  const [identities, roles] = await Promise.all([
    listIdentities(user.id),
    listRoles(user.id, { at: Date.now() / 1000 }),
  ]);

  return { id: user.id, name: user.name, identities, roles };
});
