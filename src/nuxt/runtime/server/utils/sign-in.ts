import { type RequestEvent, useRuntimeConfig } from "nuxt/server";
import { UnauthError, isUnauthError } from "unauth/error";
import type { FlowIntent, FlowKey, FlowResult } from "unauth/n";
import { readUser } from "../_internal/context.ts";
import { httpError } from "../_internal/errors.ts";
import { getFunctions, required } from "../_internal/functions.ts";
import { secretKey } from "../_internal/keys.ts";
import { beginSession } from "../_internal/grants.ts";

/** What a sign-in started by a signed-in user carries to its callback: who asked to link. */
export interface SignInMemo {
  userId: string;
}

/** The options every sign-in route shares, as {@link signInHooks} returns them. */
export interface SignInHooks {
  /** The flow key, derived from `appSecret` once per process. */
  key: () => Promise<FlowKey>;
  /** `runtimeConfig.unauth.origin`, absent while it is empty. */
  origin?: string;
  /** A signed-in user's start asks to link when the application has `signIn.link`: the memo. */
  onStart: (event: RequestEvent) => Promise<FlowIntent<SignInMemo> | undefined>;
  /** With a memo, links the identity to that user, still signed in. Otherwise `signIn.account`, then the session and its grants. */
  onSuccess: (event: RequestEvent, result: FlowResult<unknown, SignInMemo>) => Promise<void>;
  /**
   * A start refused for its method (a signed-in user following a link, not submitting a form)
   * lands on `/?unauth_error=ERR_AUTHN_CROSS_SITE_START`. Any other failure is thrown as the
   * framework's HTTP error, its `code` in `data`.
   */
  onError: (event: RequestEvent, error: UnauthError) => Response;
}

/**
 * The options every sign-in route repeats, to spread into any `define<X>Handler` or
 * `defineSignInHandler` of `unauth/n`. The module's own provider routes are built with it.
 *
 * @example
 * const hooks = signInHooks();
 * export default defineEventHandler(
 *   defineAtprotoHandler({
 *     provider: atproto,
 *     ...hooks,
 *     onStart: async (event) => ({ ...(await hooks.onStart(event)), loginHint: "alice.bsky.social" }),
 *   }),
 * );
 */
export function signInHooks(): SignInHooks {
  const { origin } = useRuntimeConfig().unauth;
  return {
    key: () => secretKey("unauth:flow"),
    ...(origin ? { origin } : {}),
    onStart,
    onSuccess,
    onError,
  };
}

async function onStart(event: RequestEvent): Promise<FlowIntent<SignInMemo> | undefined> {
  if (getFunctions().link === undefined) return undefined;
  const user = await readUser(event);
  return user === undefined ? undefined : { memo: { userId: user.id } };
}

async function onSuccess(
  event: RequestEvent,
  { identity, memo }: FlowResult<unknown, SignInMemo>,
): Promise<void> {
  if (memo !== undefined) {
    const user = await readUser(event);
    if (user === undefined || user.id !== memo.userId) {
      throw new UnauthError("The session changed during the link.", "ERR_AUTHN_UNAUTHENTICATED", {
        status: 401,
      });
    }
    await required("link")(user, identity, event);
    return;
  }
  const user = await required("account")(identity, event);
  await beginSession(event, user);
}

function onError(_event: RequestEvent, error: UnauthError): Response {
  if (isUnauthError(error, "ERR_AUTHN_CROSS_SITE_START") && error.cause.reason === "method") {
    return new Response(null, {
      status: 302,
      headers: { "location": `/?unauth_error=${error.code}`, "cache-control": "no-store" },
    });
  }
  throw httpError(error);
}
