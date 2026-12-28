import { defineHandler } from "nitro";
import { session } from "#unauth/server";

import { deleteUser } from "../utils/accounts.ts";

export default defineHandler(async (event) => {
  const { user } = await session.require(event);
  await deleteUser(user.id);
  await session.clear(event);
  return { ok: true };
});
