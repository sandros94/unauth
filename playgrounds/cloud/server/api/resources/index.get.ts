import { defineEventHandler } from "nuxt/server";
import type { Resource } from "#shared/types/cloud";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  await requireUser(event);

  const db = await useDB();
  const { rows } = await db.sql<{
    rows: Resource[];
  }>`SELECT id, kind, name, place FROM resources ORDER BY place`;
  const decisions = await answers(
    event,
    rows.map(({ place }) => ({ permission: "resource:read", place })),
  );

  return rows.filter((_, index) => decisions[index]?.allowed).map(toResource);
});
