import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const secret = await requireResource(getRouterParam(event, "id") ?? "", "secret");

  await authorize(event, { permission: "secret:access", place: secret.place });

  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { value: string }[];
  }>`SELECT value FROM secret_values WHERE secret_id = ${secret.id}`;
  const stored = rows[0];
  if (stored === undefined) throw notFound("This secret has no value yet.");

  return { value: stored.value };
});
