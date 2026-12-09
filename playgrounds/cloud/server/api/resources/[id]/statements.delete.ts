import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const caller = await requireUser(event);
  const { kind, subject, value } = await readFields(event, ["kind", "subject", "value"]);
  const resource = await requireResource(getRouterParam(event, "id") ?? "");

  await authorize(event, { permission: "access:manage", place: resource.place }, { fresh: true });
  await assertSubject(caller.id, subject);
  if (!isStatementKind(kind)) throw notFound("No such statement here.");

  const db = await useDB();
  const { changes } =
    await db.sql`DELETE FROM statements WHERE kind = ${kind} AND subject = ${subject} AND value = ${value} AND place = ${resource.place}`;
  if (!changes) throw notFound("No such statement here.");

  return { kind, subject, value, place: resource.place };
});
