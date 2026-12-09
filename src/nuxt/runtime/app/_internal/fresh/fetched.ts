import type { useRequestFetch } from "#app";
import { routes } from "#build/unauth/routes.mjs";
import type { UnauthState } from "#unauth/types";

/** Whether {@link freshState} fetches: what it returns may then be of another session. */
export const fetchesState = true;

/**
 * The state a refresh of the permissions starts again from, with `session.kind: "external"`: the
 * whole state from `GET {api}/session`, since a sign-in or a sign-out happens outside the module
 * and nothing else tells the browser of it.
 */
export function freshState(
  _current: UnauthState,
  fetch: ReturnType<typeof useRequestFetch>,
  signal: AbortSignal,
): Promise<UnauthState> {
  return fetch<UnauthState>(`${routes.api}/session`, { signal });
}
