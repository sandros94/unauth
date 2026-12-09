import { type ComputedRef, type Ref, computed } from "vue";
import { useNuxtApp, useRequestFetch, useState } from "#app";
import { routes } from "#build/unauth/routes.mjs";
import type { UnauthState, User } from "#unauth/types";
import { cancelPending, whilePending } from "../_internal/pending.ts";
import { fetchedState } from "../_internal/state.ts";

/** What {@link useUserSession} returns. */
export interface UserSession {
  /** The signed-in user, `null` for nobody. */
  user: ComputedRef<User | null>;
  loggedIn: ComputedRef<boolean>;
  /** Whether the state was filled: at server render, or by a fetch in the browser. */
  ready: ComputedRef<boolean>;
  /**
   * Fetches the whole state again from `GET {api}/session`: the user, the grants and the answers.
   * A sign-out that starts while it is on its way cancels it, and it then changes nothing.
   */
  refresh: () => Promise<void>;
  /**
   * Signs out: cancels the requests the module has out, then sends `DELETE {api}/session` and
   * empties the whole state. Other tabs learn of it when they next fetch the state.
   */
  clear: () => Promise<void>;
}

/** The signed-in user, filled at server render from the request with no request of its own. */
export function useUserSession(): UserSession {
  const { state, ready } = unauthState();
  const nuxtApp = useNuxtApp();
  const fetch = useRequestFetch();
  const url = `${routes.api}/session`;
  return {
    user: computed(() => state.value.user),
    loggedIn: computed(() => state.value.user !== null),
    ready: computed(() => ready.value),
    refresh: async () => {
      const asked = state.value;
      const next = await whilePending(nuxtApp, (signal) => fetch<UnauthState>(url, { signal }));
      if (next !== undefined) fetchedState(state, next, asked);
      ready.value = true;
    },
    clear: async () => {
      cancelPending(nuxtApp);
      await fetch(url, { method: "DELETE" });
      state.value = { user: null };
      ready.value = true;
    },
  };
}

/** The state the plugins fill and {@link useUserSession} reads. */
export function unauthState(): { state: Ref<UnauthState>; ready: Ref<boolean> } {
  return {
    state: useState<UnauthState>("unauth:session", () => ({ user: null })),
    ready: useState<boolean>("unauth:ready", () => false),
  };
}
