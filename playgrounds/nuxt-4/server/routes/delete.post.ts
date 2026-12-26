import { defineEventHandler } from "nuxt/server";
import { session } from "#unauth/server";

export default defineEventHandler(async (event) => {
  const { user } = await session.require(event);
  await deleteUser(user.id);
  await session.clear(event);
  return { ok: true };
});
