import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const user = await requireUser(event);
  const id = getRouterParam(event, "id") ?? "";

  const rows = await sql<ViewRow>(
    `WITH target AS (SELECT * FROM items WHERE id = $2 AND kind IN ('drive', 'folder'))
     SELECT 'self' AS role, id, kind, name, place FROM target
     UNION ALL
     SELECT 'parent', i.id, i.kind, i.name, i.place FROM items i
       JOIN target ON i.id = target.parent_id
     UNION ALL
     SELECT 'child', i.id, i.kind, i.name, i.place FROM items i
       JOIN target ON i.parent_id = target.id
     UNION ALL
     SELECT DISTINCT 'held', target.id, target.kind, s.value, target.place FROM statements s
       JOIN target ON s.place = target.place
       WHERE s.kind = 'assign' AND (s.expires_at IS NULL OR s.expires_at > $3)
         AND (s.subject = $1 OR s.subject IN (SELECT team_id FROM memberships WHERE member = $1))`,
    [user.id, id, seconds()],
  );
  const folder = rows.find(({ role }) => role === "self");
  if (folder === undefined) throw notFound("No such folder.");
  const parent = rows.find(({ role }) => role === "parent");
  const children = rows
    .filter(({ role }) => role === "child")
    .toSorted((a, b) =>
      a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind < b.kind ? 1 : -1,
    );

  const shown = await readVisiblePlaces(event, [folder, ...(parent ? [parent] : []), ...children]);
  if (!shown.has(folder.place)) throw forbidden("This folder isn't shared with you.");

  return {
    folder: toItem(folder),
    parent: parent && shown.has(parent.place) ? toItem(parent) : null,
    items: children.filter((item) => shown.has(item.place)).map(toItem),
    roles: rows.filter(({ role }) => role === "held").map(({ name }) => name),
  };
});
