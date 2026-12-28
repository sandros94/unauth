import {
  type RequestEvent,
  createError,
  defineEventHandler,
  deriveSecret,
  readBody,
} from "nuxt/server";
import { base64UrlStringify } from "unauth/utils";
import { defineAtprotoHandler } from "unauth/n/providers/atproto";
import { authz, session } from "#unauth/server";
import { publicFetch } from "../../../../nitro/server/utils/public-fetch";

export default defineEventHandler(
  defineAtprotoHandler({
    provider: atproto,
    fetch: publicFetch,
    key: async () => {
      const hex = await deriveSecret("unauth:flow");
      const bytes = Uint8Array.from(hex.match(/../g)!, (pair) => Number.parseInt(pair, 16));
      return { kty: "oct", k: base64UrlStringify(bytes), alg: "A256GCM" } as const;
    },
    onStart: async (event: RequestEvent) => {
      const intents = event.url.searchParams.getAll("intent");
      if (
        event.req.method !== "POST" ||
        (intents.length && (intents.length !== 1 || intents[0] !== "link"))
      )
        throw createError({ status: 400, message: "Start from the sign-in form." });
      const body: { login?: unknown } | undefined = await readBody(event);
      const loginHint = body?.login;
      if (typeof loginHint !== "string" || !loginHint)
        throw createError({ status: 400, message: "Enter your handle." });
      if (!intents.length) return { loginHint };
      const { id } = await session.require(event);
      return { loginHint, memo: { id } };
    },
    onSuccess: async (event, { identity, memo }) => {
      if (memo) {
        const current = await session.require(event);
        if (current.id !== memo.id)
          throw createError({ status: 409, message: "Session changed. Start again." });
        await linkIdentity(current.user.id, identity);
        return;
      }
      const { id } = await findOrCreateUser(identity);
      const grants = authz.issue(await readBlogEvidence(id));
      await session.create(event, {
        user: { id, name: identity.name ?? identity.subject },
        grants,
      });
    },
  }),
);
