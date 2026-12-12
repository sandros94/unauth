import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const user = await requireUser(event);

  const rows = await sql<ViewRow>(
    `SELECT 'drive' AS role, i.id, i.kind, i.name, i.place FROM items i
       JOIN people p ON p.org_id = i.org_id WHERE p.id = $1 AND i.kind = 'drive'
     UNION ALL
     SELECT 'shared', i.id, i.kind, i.name, i.place FROM items i
       WHERE i.kind <> 'drive' AND i.place IN (
         SELECT place FROM statements WHERE subject = $1 AND kind IN ('allow', 'assign')
           AND (expires_at IS NULL OR expires_at > $2))
     UNION ALL
     SELECT 'org', o.id, 'org', o.name, o.place FROM orgs o
       JOIN people p ON p.org_id = o.id WHERE p.id = $1`,
    [user.id, seconds()],
  );
  const org = rows.find(({ role }) => role === "org");
  const drives = rows.filter(({ role }) => role === "drive");
  const shared = rows.filter(({ role }) => role === "shared");

  const shown = await readVisiblePlaces(event, [...drives, ...shared]);

  return {
    org: org === undefined ? null : { id: org.id, name: org.name },
    drives: drives.filter((item) => shown.has(item.place)).map(toItem),
    shared: shared.filter((item) => shown.has(item.place)).map(toItem),
  };
});
