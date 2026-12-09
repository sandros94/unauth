import { defineEventHandler, getRouterParams } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const user = await requireUser(event);
  const { provider, subject } = getRouterParams(event, { decode: true });

  await unlinkIdentity(user.id, { provider: provider!, subject: subject! });
});
