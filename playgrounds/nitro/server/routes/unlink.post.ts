import { HTTPError, defineHandler } from "nitro";
import { assertBodySize, readBody } from "nitro/h3";
import { sessionRequire } from "#unauth/server";

import { unlinkIdentity } from "../utils/accounts.ts";

export default defineHandler(async (event) => {
  const { user } = await sessionRequire(event);
  assertBodySize(event, 16_384);
  const body: { provider?: unknown; subject?: unknown } | undefined = await readBody(event);

  if (typeof body?.provider !== "string" || typeof body.subject !== "string")
    throw new HTTPError({ status: 400, message: "provider and subject required" });

  await unlinkIdentity(user.id, { provider: body.provider, subject: body.subject });

  return { ok: true };
});
