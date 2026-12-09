import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const member = getRouterParam(event, "member", { decode: true }) ?? "";
  const group = await requireManagedGroup(event, member);

  const db = await useDB();
  const { changes } =
    await db.sql`DELETE FROM memberships WHERE group_id = ${group.id} AND member = ${member}`;
  if (!changes) throw notFound("This person isn't in the group.");

  return { group: group.id, member };
});
