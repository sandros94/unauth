import { type RequestEvent, defineEventHandler, readBody } from "nuxt/server";
import { defineAtprotoHandler } from "unauth/n/providers/atproto";

const hooks = signInHooks();

export default defineEventHandler(
  defineAtprotoHandler({
    provider: atproto,
    ...hooks,
    onStart: async (event: RequestEvent) => {
      if (event.req.method !== "POST") return;
      const body: { login?: unknown } | undefined = await readBody(event);
      const loginHint = body?.login;
      return {
        ...(await hooks.onStart(event)),
        ...(typeof loginHint === "string" && loginHint ? { loginHint } : {}),
      };
    },
  }),
);
