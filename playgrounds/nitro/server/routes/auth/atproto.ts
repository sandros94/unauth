import { type H3Event, HTTPError } from "nitro";
import { assertBodySize } from "nitro/h3";
import { useRuntimeConfig } from "nitro/runtime-config";
import { deriveJWK } from "unauth/n";
import { defineAtprotoHandler } from "unauth/n/providers/atproto";
import { authz, session } from "#unauth/server";

import { findOrCreateUser, linkIdentity } from "../../utils/accounts.ts";
import { atproto } from "../../utils/atproto.ts";
import { publicFetch } from "../../utils/public-fetch.ts";
import { openNotebook } from "../../utils/session.ts";

// AT Protocol needs a handle from our form and a restricted fetch for discovery.
export default defineAtprotoHandler({
  provider: atproto,
  key: () => deriveJWK(useRuntimeConfig().unauth.secret, { info: "unauth:flow" }),
  fetch: publicFetch,
  async onStart(event: H3Event) {
    const intents = event.url.searchParams.getAll("intent");
    if (
      event.req.method !== "POST" ||
      (intents.length && (intents.length !== 1 || intents[0] !== "link"))
    ) {
      throw new HTTPError({ status: 400, message: "Start from the sign-in form." });
    }
    assertBodySize(event, 4096);
    const loginHint = (await event.req.formData()).get("login");
    if (typeof loginHint !== "string" || !loginHint)
      throw new HTTPError({ status: 400, message: "Enter your handle." });
    if (!intents.length) return { loginHint };
    const { id } = await session.require(event);
    return { loginHint, memo: { id } };
  },
  async onSuccess(event, { identity, memo }) {
    if (memo) {
      const current = await session.require(event);
      if (current.id !== memo.id)
        throw new HTTPError({ status: 409, message: "Session changed. Start again." });
      await linkIdentity(current.user.id, identity);
      return;
    }

    const { id } = await findOrCreateUser(identity);
    await session.create(
      event,
      openNotebook(authz, { id, name: identity.name ?? identity.subject }, "personal"),
    );
  },
});
