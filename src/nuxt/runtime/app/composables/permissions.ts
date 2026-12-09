import { type MaybeRefOrGetter, type Ref, getCurrentScope, toValue, watch } from "vue";
import { type NuxtApp, useNuxtApp, useRequestEvent, useRequestFetch } from "#app";
import type { RequestEventContext } from "nuxt/schema";
import type { Question } from "unauth/z";
import { routes } from "#build/unauth/routes.mjs";
import type { Permission, UnauthContext, UnauthState } from "#unauth/types";
import { freshState, fetchesState } from "#unauth/fresh";
import { agedRefresher, localAged } from "#unauth/local";
import { type ReadContext, clockOf } from "../_internal/clock.ts";
import { knownCan, remember } from "../_internal/known.ts";
import { mountQuestions, mountedQuestions } from "../_internal/mounted.ts";
import type { AnswersQueue } from "../_internal/queue.ts";
import { queueOf, refreshed, unknown } from "../_internal/refresh.ts";
import { whilePending } from "../_internal/pending.ts";
import { fetchedState } from "../_internal/state.ts";
import { unauthState } from "./session.ts";

/** What {@link usePermissions} returns. */
export interface Permissions {
  /**
   * Whether the signed-in user may: from the grants the state holds when they cover the place,
   * else from the answers it holds, `false` for anything not known.
   */
  can: (question: Question<Permission>) => boolean;
  /**
   * Drops the answers held for the signed-in user and asks every mounted question again, with one
   * `POST {api}/answers` and no `GET {api}/session`. With `session.kind: "external"` it fetches
   * the whole state from `GET {api}/session` first, the user included: call it after a sign-in or
   * a sign-out, which happen outside the module. What the state held until then stays readable,
   * and is replaced at once when the new answers arrive. Nothing at server render.
   */
  refresh: () => Promise<void>;
}

/**
 * Reads the permissions the state holds for the signed-in user. With `questions`, also a promise
 * of itself, settled once they are answered: at server render through the request, in the browser
 * through one `POST {api}/answers` for what the state does not hold, gathered with every other
 * asked in the same tick. When the state is replaced, by a sign-in, a sign-out or a refresh, the
 * questions are asked again, and so they are when `questions` is a getter whose value changes.
 * Grants the browser holds past the age at which they are issued again still answer, and start
 * one refresh of the state.
 *
 * @example
 * const { can } = await usePermissions([{ permission: "post:publish" }]);
 */
export function usePermissions(): Permissions;
export function usePermissions(
  questions: MaybeRefOrGetter<readonly Question<Permission>[]>,
): Permissions & Promise<Permissions>;
export function usePermissions(
  questions?: MaybeRefOrGetter<readonly Question<Permission>[]>,
): Permissions | (Permissions & Promise<Permissions>) {
  const { state } = unauthState();
  const nuxtApp = useNuxtApp();
  const fetch = useRequestFetch();
  const queue = import.meta.client ? queueOf(nuxtApp, { fetch, state }) : undefined;
  const mounted = () => mountedQuestions(nuxtApp);
  const now = clockOf(nuxtApp);
  const onAged = queue ? agedOf(nuxtApp, { state, fetch, queue, mounted, now }) : undefined;
  const read: ReadContext = onAged ? { now, onAged } : { now };

  const permissions: Permissions = {
    can: (question) => knownCan(state.value, question, read) ?? false,
    refresh: () => {
      if (queue === undefined) return Promise.resolve();
      const asked = state.value;
      return refreshed(state, {
        start: async (current) =>
          (await whilePending(nuxtApp, (signal) => freshState(current, fetch, signal))) ?? current,
        queue,
        questions: mounted,
        now,
        replace: (next) => {
          if (fetchesState) fetchedState(state, next, asked);
          else state.value = next;
        },
      });
    },
  };
  if (questions === undefined) return permissions;

  const settle = settler(state, { queue, read });
  if (import.meta.client && getCurrentScope() !== undefined) {
    watch([() => state.value, () => toValue(questions)], () => void settle(toValue(questions)));
    mountQuestions(nuxtApp, questions);
  }

  return Object.assign(
    settle(toValue(questions)).then(() => permissions),
    permissions,
  );
}

function agedOf(
  nuxtApp: NuxtApp,
  context: {
    state: Ref<UnauthState>;
    fetch: ReturnType<typeof useRequestFetch>;
    queue: AnswersQueue;
    mounted: () => Question<Permission>[];
    now: () => number;
  },
): (() => void) | undefined {
  const { state, fetch, queue, mounted, now } = context;

  return agedRefresher(nuxtApp, {
    aged: () => localAged(state.value, now),
    refresh: () => {
      const asked = state.value;
      return refreshed(state, {
        start: async (current) =>
          (await whilePending(nuxtApp, (signal) =>
            fetch<UnauthState>(`${routes.api}/session`, { retry: 0, signal }),
          )) ?? current,
        queue,
        questions: mounted,
        now,
        replace: (next) => fetchedState(state, next, asked),
      });
    },
  });
}

function settler(
  state: Ref<UnauthState>,
  context: { queue: AnswersQueue | undefined; read: ReadContext },
): (questions: readonly Question<Permission>[]) => Promise<void> {
  const { queue, read } = context;
  const request: RequestEventContext | undefined = import.meta.server
    ? useRequestEvent()?.context
    : undefined;
  const unauth: UnauthContext | undefined = request?.unauth;

  return async (questions) => {
    const current = state.value;
    if (current.user === null) return;
    const asked = unknown(current, questions, read);
    if (asked.length === 0) return;

    const answers = queue ? await queue.ask(asked) : await unauth?.answers(asked);
    if (answers !== undefined && state.value === current) remember(current, asked, answers);
  };
}
