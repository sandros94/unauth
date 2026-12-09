import type { RequestEvent } from "nuxt/server";
import { UnauthError } from "unauth/error";
import type { WebSessionEvent } from "unauth/session";
import type { Grants } from "unauth/z";
import type { User } from "#unauth/types";
import { unauthContext } from "../_internal/context.ts";
import { answered, httpError } from "../_internal/errors.ts";
import { beginSession, rotateSession } from "../_internal/grants.ts";
import { type AnySession, endSession, sessionOf } from "../_internal/session.ts";

/** The signed-in user of this request, `undefined` for nobody. */
export function getUser(event: RequestEvent): Promise<User | undefined> {
  return unauthContext(event).user();
}

/**
 * The signed-in user of this request.
 * @throws a `401` with `ERR_AUTHN_UNAUTHENTICATED` as `data.code` when nobody is signed in.
 */
export async function requireUser(event: RequestEvent): Promise<User> {
  const user = await getUser(event);
  if (user === undefined) {
    throw httpError(
      new UnauthError("Sign in first.", "ERR_AUTHN_UNAUTHENTICATED", { status: 401 }),
    );
  }
  return user;
}

/**
 * Starts the session for `user`, replacing any previous one: a new session, never the old one
 * with a new user in it. With `grants` on, the user's grants are issued into it first.
 */
export function setUserSession(event: RequestEvent, user: User): Promise<void> {
  return answered(() => beginSession(event, user));
}

/** Ends the session of this request. */
export function clearUserSession(event: RequestEvent): Promise<void> {
  return answered(() => endSession(event));
}

/**
 * Moves the session of this request under a new token, so that the old one names nothing: after
 * a change of what the person signs in with, for example. With `grants` on they are written in
 * the same move: `grants` when handed in, and nothing is read then, else issued from one read of
 * the statements. Nothing for nobody signed in. For a session of `kind: "opaque"`.
 */
export function rotateUserSession(event: RequestEvent, grants?: Grants): Promise<void> {
  return answered(() => rotateSession(event, grants));
}

/**
 * The session object of this request, of either kind. Server code reaches it through
 * `#unauth/session`, which the build types for the configured kind.
 */
export function useUnauthSession(event: WebSessionEvent): Promise<AnySession> {
  return answered(() => sessionOf(event));
}
