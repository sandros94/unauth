import { defineEventHandler, getRouterParam } from "nuxt/server";
import { placeCovers, placeKey, placeRange } from "unauth/z";

export default defineEventHandler(async (event) => {
  await requireUser(event);
  const id = getRouterParam(event, "id") ?? "";
  const { to: target } = await readFields(event, ["to"]);

  const found = await readItems([id, target]);
  const item = found.get(id);
  const to = found.get(target);
  if (item === undefined || to === undefined) throw notFound("No such item.");
  if (item.kind === "drive" || !containers.includes(to.kind) || item.org !== to.org) {
    throw unprocessable("A file or a folder moves into a drive or a folder of its organisation.");
  }
  if (placeCovers(item.place, to.place)) throw unprocessable("A folder can't move into itself.");
  if (to.id === item.parent) return toItem(item);

  const decisions = await answers(
    event,
    [
      { permission: "file:write", place: item.place },
      { permission: "file:write", place: to.place },
    ],
    { fresh: true },
  );
  if (!decisions.every(({ allowed }) => allowed)) {
    throw forbidden("Moving needs the right to edit both this item and where it goes.");
  }

  const place = placeKey([[item.kind, item.id]], { under: to.place });
  const { after, before } = placeRange(item.place);
  const params = [place, item.place.length + 1, item.place, after, before];
  const under = "WHERE place = $3 OR (place > $4 AND place < $5)";
  await inTransaction(async (tx) => {
    await tx.query(
      `UPDATE items SET place = $1 || substr(place, $2),
         parent_id = CASE WHEN id = $6 THEN $7 ELSE parent_id END ${under}`,
      [...params, item.id, to.id],
    );
    await tx.query(`UPDATE statements SET place = $1 || substr(place, $2) ${under}`, params);
  });

  return { ...toItem(item), place };
});
