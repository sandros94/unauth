import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const resource = await requireResource(getRouterParam(event, "id") ?? "");

  await authorize(event, { permission: "resource:read", place: resource.place });

  const db = await useDB();
  const { rows } = await db.sql<{
    rows: Operation[];
  }>`SELECT operations.id, operations.kind, people.name AS actor, operations.at
     FROM operations JOIN people ON people.id = operations.actor
     WHERE operations.resource_id = ${resource.id}
     ORDER BY operations.at DESC, operations.id DESC LIMIT 20`;

  return rows.map(({ id, kind, actor, at }) => ({ id, kind, actor, at }));
});
