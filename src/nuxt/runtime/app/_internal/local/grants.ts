import { isUnauthError } from "unauth/error";
import { type Question, could } from "unauth/z";
import { catalog, clockTolerance, maxAge } from "#build/unauth/catalog.mjs";
import type { Permission, UnauthState } from "#unauth/types";
import type { ReadContext } from "../clock.ts";

export { agedRefresher } from "../aged.ts";

/**
 * The answer the state's grants give to `question`, `undefined` when they do not cover its place
 * or `context.now` reads earlier than their issue by more than `clockTolerance`. Grants past the
 * age at which they are issued again still answer, and `context.onAged` is called so that a
 * refresh starts.
 */
export function localCan(
  state: UnauthState,
  question: Question<Permission>,
  context: ReadContext,
): boolean | undefined {
  const { grants } = state;
  if (grants === undefined) return undefined;
  const { now, onAged } = context;

  try {
    const decision = could(catalog, grants, question, { now, clockTolerance });
    if (localAged(state, now)) onAged?.();

    return decision.covered ? decision.allowed : undefined;
  } catch (error) {
    if (isUnauthError(error, "ERR_AUTHZ_GRANTS_TIME")) return undefined;
    throw error;
  }
}

/**
 * Whether the state holds grants past the age at which they are issued again, at `now`, with
 * `clockTolerance` added for this clock that did not issue them.
 */
export function localAged(state: UnauthState, now: () => number): boolean {
  const { grants } = state;
  if (grants === undefined || maxAge === undefined) return false;

  return now() / 1000 >= grants.at + maxAge + clockTolerance;
}
