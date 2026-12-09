import { type Ref, toRaw } from "vue";
import type { Grants } from "unauth/z";
import type { UnauthState } from "#unauth/types";

/**
 * Puts `next`, which this tab fetched, in `state`, while the tab still holds the session it held
 * when the request left, `asked`: a sign-in or a sign-out meanwhile makes the answer stale. The
 * user stays the same object while the person and their fields are the same, so that what watches
 * it sees no change.
 */
export function fetchedState(state: Ref<UnauthState>, next: UnauthState, asked: UnauthState): void {
  const held = state.value;
  if (!sameSession(held, asked)) return;
  const { user } = toRaw(held);
  const kept = user !== null && next.user !== null && sameSession(next, held);

  state.value =
    kept && JSON.stringify(user) === JSON.stringify(next.user) ? { ...next, user } : next;
}

/**
 * Puts `grants`, which a request of this tab issued again, in `state`: only while the tab holds the
 * session it held when the request left, `asked`, and grants not issued later.
 */
export function issuedGrants(state: Ref<UnauthState>, grants: Grants, asked: UnauthState): void {
  const held = state.value;
  if (held.user === null || !sameSession(held, asked)) return;
  if (held.grants !== undefined && grants.at < held.grants.at) return;

  held.grants = grants;
}

function sameSession(a: UnauthState, b: UnauthState): boolean {
  return a.user?.id === b.user?.id && a.signedInAt === b.signedInAt;
}
