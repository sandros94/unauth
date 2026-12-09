import type { Ref } from "vue";
import type { NuxtApp, useRequestFetch } from "#app";
import type { Question } from "unauth/z";
import type { AnswersResponse, Permission, UnauthState } from "#unauth/types";
import type { ReadContext } from "./clock.ts";
import { knownCan, remember } from "./known.ts";
import { type AnswersQueue, answersQueue } from "./queue.ts";
import { whilePending } from "./pending.ts";
import { issuedGrants } from "./state.ts";

/** What one refresh of the state reads, and what it does with the state it built. */
export interface RefreshContext {
  /** The state to start again from: fetched, or kept from `current` without its answers. */
  start: (current: UnauthState) => Promise<UnauthState>;
  queue: AnswersQueue;
  /** The questions mounted now. */
  questions: () => Question<Permission>[];
  /** The clock the state built is read with, in ms. */
  now: () => number;
  /** Puts the state built in its place. */
  replace: (next: UnauthState) => void;
}

/**
 * Starts the state again from `context.start`, asks what the mounted questions still lack in one
 * `POST {api}/answers`, then replaces the state once. What the state held stays readable until
 * then. Nothing is replaced when the state changed meanwhile.
 */
export async function refreshed(state: Ref<UnauthState>, context: RefreshContext): Promise<void> {
  const { start, queue, questions, now, replace } = context;
  const current = state.value;
  const next = await start(current);
  if (next === current || state.value !== current) return;

  const asked = unknown(next, questions(), { now });
  if (asked.length > 0) {
    const answers = await queue.ask(asked);
    if (answers === undefined || state.value !== current) return;
    remember(next, asked, answers);
  }

  replace(next);
}

/** The questions of `questions` that `state` tells nothing of. */
export function unknown(
  state: UnauthState,
  questions: readonly Question<Permission>[],
  context: ReadContext,
): Question<Permission>[] {
  return questions.filter((question) => knownCan(state, question, context) === undefined);
}

/**
 * The queue of `nuxtApp`, made on the first call. Grants a response carries, issued again by its
 * request, replace those of `state` at once, its answers kept, while the tab still holds the
 * session it held when the request left.
 */
export function queueOf(
  nuxtApp: NuxtApp,
  context: { fetch: ReturnType<typeof useRequestFetch>; state: Ref<UnauthState> },
): AnswersQueue {
  let queue = queues.get(nuxtApp);
  if (queue === undefined) {
    const { fetch, state } = context;
    queue = answersQueue(async (url, options) => {
      const asked = state.value;
      const response = await whilePending(nuxtApp, (signal) =>
        fetch<AnswersResponse>(url, { ...options, signal }),
      );
      if (response?.grants !== undefined) issuedGrants(state, response.grants, asked);
      return response;
    });
    queues.set(nuxtApp, queue);
  }
  return queue;
}

const queues = new WeakMap<NuxtApp, AnswersQueue>();
