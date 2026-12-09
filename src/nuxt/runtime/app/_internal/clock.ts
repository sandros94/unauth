import { type NuxtApp, useRequestEvent } from "#app";
import type { RequestEventContext } from "nuxt/schema";

/** What a read of the state's grants is given: its clock, in ms, and what to call when it finds them too old. */
export interface ReadContext {
  now: () => number;
  onAged?: () => void;
}

/**
 * The clock every read of `nuxtApp` takes its time from, in ms. At server render it is the time of
 * the request, the one everything the server decided for it was decided at. In the browser it is
 * one reading for the whole hydration, so that every component reads at the same time, then the
 * browser's own clock.
 */
export function clockOf(nuxtApp: NuxtApp): () => number {
  let clock = clocks.get(nuxtApp);
  if (clock === undefined) {
    clock = import.meta.server ? requestClock(nuxtApp) : hydrationClock(nuxtApp);
    clocks.set(nuxtApp, clock);
  }
  return clock;
}

const clocks = new WeakMap<NuxtApp, () => number>();

function requestClock(nuxtApp: NuxtApp): () => number {
  const context: RequestEventContext | undefined = useRequestEvent(nuxtApp)?.context;
  const unauth = context?.unauth;
  let read: number | undefined;
  return () => unauth?.timeNow ?? (read ??= Date.now());
}

function hydrationClock(nuxtApp: NuxtApp): () => number {
  let read: number | undefined;
  return () => (nuxtApp.isHydrating ? (read ??= Date.now()) : Date.now());
}
