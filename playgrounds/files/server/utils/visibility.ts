import type { RequestEvent } from "nuxt/server";
import type { Item } from "#shared/types/files";

export interface ViewRow extends Item {
  role: "drive" | "shared" | "self" | "parent" | "child" | "held" | "org";
}

export async function readVisiblePlaces(
  event: RequestEvent,
  items: readonly Item[],
): Promise<Set<string>> {
  const decisions = await answers(
    event,
    items.map(({ place }) => ({ permission: "file:read", place })),
  );

  return new Set(items.filter((_, index) => decisions[index]?.allowed).map(({ place }) => place));
}
