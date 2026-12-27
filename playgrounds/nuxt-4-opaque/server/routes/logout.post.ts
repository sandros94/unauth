import { defineEventHandler } from "nuxt/server";
import { useAuthSession } from "../utils/session";

export default defineEventHandler(async (event) => {
  await useAuthSession(event).clear();

  return { ok: true };
});
