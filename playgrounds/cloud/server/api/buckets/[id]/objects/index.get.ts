import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const bucket = await requireResource(getRouterParam(event, "id") ?? "", "bucket");

  await authorize(event, { permission: "bucket:read", place: bucket.place });

  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { name: string; size: number }[];
  }>`SELECT name, length(body) AS size FROM objects WHERE bucket_id = ${bucket.id} ORDER BY name`;

  return rows.map(({ name, size }) => ({ name, size }));
});
