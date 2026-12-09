import type { NuxtApp } from "#app";
import type { Question } from "unauth/z";
import type { Permission, UnauthState } from "#unauth/types";
import type { ReadContext } from "../clock.ts";

/** Without `client.grants` the browser holds no grants: nothing is answered locally. */
export function localCan(
  _state: UnauthState,
  _question: Question<Permission>,
  _context: ReadContext,
): undefined {
  return undefined;
}

/** Without `client.grants` the browser holds no grants, which never age. */
export function localAged(_state: UnauthState, _now: () => number): false {
  return false;
}

/** Without `client.grants` no read finds grants too old: nothing to refresh. */
export function agedRefresher(
  _nuxtApp: NuxtApp,
  _context: { aged: () => boolean; refresh: () => Promise<void> },
): undefined {
  return undefined;
}
