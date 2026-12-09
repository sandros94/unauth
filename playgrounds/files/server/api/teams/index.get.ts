import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const { org } = await requireOrg(event);

  await authorize(event, { permission: "member:manage", place: org.admin });

  return sql<{ id: string; name: string; members: string[] }>(
    `SELECT t.id, t.name,
       COALESCE((SELECT json_agg(p.name ORDER BY p.name) FROM memberships m
         JOIN people p ON p.id = m.member WHERE m.team_id = t.id), '[]') AS members
     FROM teams t WHERE t.org_id = $1 ORDER BY t.name`,
    [org.id],
  );
});
