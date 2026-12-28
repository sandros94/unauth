import { defineHandler, HTTPError } from "nitro";
import { session } from "#unauth/server";

import { listIdentities } from "../utils/accounts.ts";

export default defineHandler(async (event) => {
  event.res.headers.set("Cache-Control", "no-store");
  const { user } = await session.require(event);
  const identities = await listIdentities(user.id);
  if (!identities.length) throw new HTTPError({ status: 401, message: "Sign in again." });

  return { ...(await session.public(event)), identities };
});
