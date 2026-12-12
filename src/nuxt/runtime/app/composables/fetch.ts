import { type MaybeRefOrGetter, type MultiWatchSources, computed, toValue, watch } from "vue";
import {
  type UseAsyncDataAddon,
  type UseFetchAddon,
  defineUseAsyncDataAddon,
  defineUseFetchAddon,
} from "#app/composables/addons";
import { type UseAsyncData, createUseAsyncData } from "#app/composables/asyncData";
import { type UseFetch, createUseFetch } from "#app/composables/fetch";
import { unauthState } from "./session.ts";

/**
 * An add-on for `createUseFetch` that ties a fetch to the signed-in person, and to what that
 * person may do when the call passes the question as `enabled`. The fetch is open while someone
 * is signed in and `enabled`, when given, is true. Nothing is sent while it is closed. When it
 * closes, at sign-out or when the person may no longer, the request that is out is cancelled and
 * the data emptied. It is fetched again when it opens and when another person signs in, unless
 * the call fetches on demand (`immediate: false`, or `watch: false`).
 *
 * @example
 * export const useApiFetch = createUseFetch({ baseURL: "/api", addons: [unauthFetch] });
 */
export const unauthFetch: UseFetchAddon<{}, void> = defineUseFetchAddon({
  setup: (options) => signedIn(options),
});

/**
 * The same add-on for `createUseAsyncData`.
 *
 * @example
 * export const useAccountData = createUseAsyncData({ addons: [unauthAsyncData] });
 */
export const unauthAsyncData: UseAsyncDataAddon<{}, void> = defineUseAsyncDataAddon({
  setup: (options) => signedIn(options),
});

/**
 * `useFetch` with {@link unauthFetch}.
 *
 * @example
 * const { data: posts } = await useAuthFetch("/api/posts");
 */
export const useAuthFetch: UseFetch = createUseFetch({ addons: [unauthFetch] });

/**
 * `useAsyncData` with {@link unauthAsyncData}.
 *
 * @example
 * const requestFetch = useRequestFetch();
 * const { data: tree } = await useAuthAsyncData("tree", () => requestFetch("/api/tree"));
 */
export const useAuthAsyncData: UseAsyncData = createUseAsyncData({ addons: [unauthAsyncData] });

interface Gated {
  enabled?: MaybeRefOrGetter<boolean>;
  immediate?: boolean;
  watch?: MultiWatchSources | false;
}

function signedIn(options: Gated): (asyncData: { clear: () => void }) => void {
  const { state } = unauthState();
  const person = computed(() => state.value.user?.id);
  const { enabled } = options;
  const open = computed(
    () => person.value !== undefined && (enabled === undefined || toValue(enabled)),
  );
  options.enabled = open;
  if (options.immediate !== false && options.watch !== false) {
    options.watch = [...(options.watch ?? []), person, open];
  }
  return (asyncData) => {
    if (import.meta.client) {
      watch(open, (isOpen) => {
        if (!isOpen) asyncData.clear();
      });
    }
  };
}
