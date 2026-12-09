import type { NuxtApp } from "#app";

/**
 * Sends a request of the module's own from `nuxtApp`, with the signal that cancels it. Its answer,
 * or `undefined` when {@link cancelPending} cancelled it before the answer arrived.
 */
export async function whilePending<T>(
  nuxtApp: NuxtApp,
  send: (signal: AbortSignal) => Promise<T>,
): Promise<T | undefined> {
  let controller = controllers.get(nuxtApp);
  if (controller === undefined) {
    controller = new AbortController();
    controllers.set(nuxtApp, controller);
  }
  const { signal } = controller;
  try {
    return await send(signal);
  } catch (error) {
    if (signal.aborted) return undefined;
    throw error;
  }
}

/**
 * Cancels every request the module sent from `nuxtApp` that is still out. A session that is being
 * ended must get no answer after its sign-out: one that carries a new cookie would bring it back.
 */
export function cancelPending(nuxtApp: NuxtApp): void {
  controllers.get(nuxtApp)?.abort();
  controllers.delete(nuxtApp);
}

const controllers = new WeakMap<NuxtApp, AbortController>();
