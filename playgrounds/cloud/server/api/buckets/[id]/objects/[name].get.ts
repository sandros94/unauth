import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const bucket = await requireResource(getRouterParam(event, "id") ?? "", "bucket");
  const name = getRouterParam(event, "name", { decode: true }) ?? "";

  await authorize(event, { permission: "object:read", place: bucket.place });

  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { body: string }[];
  }>`SELECT body FROM objects WHERE bucket_id = ${bucket.id} AND name = ${name}`;
  const object = rows[0];
  if (object === undefined) throw notFound("No such object in this bucket.");

  return { name, body: object.body };
});
