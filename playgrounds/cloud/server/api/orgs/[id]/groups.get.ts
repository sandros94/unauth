import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const org = await requireResource(getRouterParam(event, "id") ?? "", "org");

  await authorize(event, { permission: "access:manage", place: org.place });

  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { id: string; name: string; members: string }[];
  }>`SELECT groups.id, groups.name,
       (SELECT json_group_array(member) FROM (SELECT member FROM memberships WHERE group_id = groups.id ORDER BY member)) AS members
     FROM groups WHERE groups.place = ${org.place} ORDER BY groups.name`;

  return rows.map(({ id, name, members }) => ({ id, name, members: parseStringArray(members) }));
});
