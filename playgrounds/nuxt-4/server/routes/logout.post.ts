import { defineEventHandler } from "nuxt/server";
import { sessionClear } from "#unauth/server";

export default defineEventHandler(async (event) => {
  await sessionClear(event);
  return { ok: true };
});
