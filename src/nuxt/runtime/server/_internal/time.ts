import type { RequestEvent } from "nuxt/server";

/**
 * The time of `event`, in ms since the epoch: the clock read the first time the request needs
 * one, then kept for that request only. Everything the request decides is decided at it, and the
 * grants it issues carry it, so that they are never read as issued in its future.
 */
export function requestTime(event: RequestEvent): number {
  let time = times.get(event);
  if (time === undefined) {
    time = Date.now();
    times.set(event, time);
  }
  return time;
}

/** {@link requestTime} in seconds, with the fraction its milliseconds give, as a scope's `at`. */
export function requestSeconds(event: RequestEvent): number {
  return requestTime(event) / 1000;
}

const times = new WeakMap<RequestEvent, number>();
