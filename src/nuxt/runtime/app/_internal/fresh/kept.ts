import { toRaw } from "vue";
import type { useRequestFetch } from "#app";
import type { UnauthState } from "#unauth/types";

/** Whether {@link freshState} fetches: it keeps the state's own user and grants. */
export const fetchesState = false;

/**
 * The state a refresh of the permissions starts again from, with a session the module keeps: the
 * user, the session and the grants `current` holds, without its answers. `current` itself for nobody, whose
 * answers are all `false`.
 */
export function freshState(
  current: UnauthState,
  _fetch: ReturnType<typeof useRequestFetch>,
  _signal: AbortSignal,
): Promise<UnauthState> {
  const { user, signedInAt, grants } = toRaw(current);
  return Promise.resolve(
    user === null
      ? current
      : {
          user,
          ...(signedInAt === undefined ? {} : { signedInAt }),
          ...(grants === undefined ? {} : { grants }),
        },
  );
}
