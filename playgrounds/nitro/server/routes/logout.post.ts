import { defineHandler } from "nitro";
import { sessionClear } from "#unauth/server";

export default defineHandler(async (event) => {
  await sessionClear(event);
  return { ok: true };
});
