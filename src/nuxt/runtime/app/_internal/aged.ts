import type { NuxtApp } from "#app";

/**
 * What a read calls when it finds the state's grants too old: it starts one `refresh`, while none
 * runs in `nuxtApp` and none is held. A refresh that failed, or that brought grants this clock
 * still reads as too old, holds the next one for {@link RETRY} ms.
 */
export function agedRefresher(
  nuxtApp: NuxtApp,
  context: { aged: () => boolean; refresh: () => Promise<void> },
): () => void {
  const held = entryOf(nuxtApp);

  return () => {
    if (held.running || Date.now() < held.until) return;
    held.running = true;
    void context
      .refresh()
      .then(
        () => !context.aged(),
        () => false,
      )
      .then((fresh) => {
        if (!fresh) held.until = Date.now() + RETRY;
        held.running = false;
      });
  };
}

/** The least time between an aged refresh that did not bring fresh grants and the next one, in ms. */
const RETRY = 10_000;

const entries = new WeakMap<NuxtApp, { running: boolean; until: number }>();

function entryOf(nuxtApp: NuxtApp): { running: boolean; until: number } {
  let entry = entries.get(nuxtApp);
  if (entry === undefined) {
    entry = { running: false, until: 0 };
    entries.set(nuxtApp, entry);
  }
  return entry;
}
