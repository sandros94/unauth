import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { name, body } = await readFields(event, ["name", "body"]);
  if (name.length > 200 || body.length > 20_000) {
    throw unprocessable("An object name holds at most 200 characters, its content 20,000.");
  }
  const bucket = await requireResource(getRouterParam(event, "id") ?? "", "bucket");

  await authorize(event, { permission: "bucket:write", place: bucket.place }, { fresh: true });

  const db = await useDB();
  await db.sql`INSERT INTO objects (bucket_id, name, body) VALUES (${bucket.id}, ${name}, ${body}) ON CONFLICT (bucket_id, name) DO UPDATE SET body = excluded.body`;

  return { name, size: body.length };
});
