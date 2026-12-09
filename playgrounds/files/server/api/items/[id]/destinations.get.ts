import { defineEventHandler, getRouterParam } from "nuxt/server";
import { placeRange } from "unauth/z";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  await requireUser(event);
  const item = await requireItem(getRouterParam(event, "id") ?? "");
  const { after, before } = placeRange(item.place);

  const rows = await sql<ItemRow>(
    `SELECT id, kind, name, place, org_id AS org, parent_id AS parent FROM items
     WHERE org_id = $1 AND kind IN ('drive', 'folder') AND id IS DISTINCT FROM $2
       AND place <> $3 AND NOT (place > $4 AND place < $5)
     ORDER BY place`,
    [item.org, item.parent, item.place, after, before],
  );
  const decisions = await answers(
    event,
    rows.map(({ place }) => ({ permission: "file:write", place })),
  );

  return rows.filter((_, index) => decisions[index]?.allowed).map(toItem);
});
