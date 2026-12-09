import { defineEventHandler, getRouterParam } from "nuxt/server";
import { placeCovers, placeKey, placeRange } from "unauth/z";

export default defineEventHandler(async (event) => {
  await requireUser(event);
  const id = getRouterParam(event, "id") ?? "";
  const { to: target } = await readFields(event, ["to"]);

  const found = await readResources([id, target]);
  const resource = found.get(id);
  const to = found.get(target);
  if (resource === undefined || to === undefined) throw notFound("No such resource.");
  if (!movableKinds.includes(resource.kind) || !containerKinds.includes(to.kind)) {
    throw unprocessable("Only a folder or a project moves, into the organisation or a folder.");
  }
  if (placeCovers(resource.place, to.place)) {
    throw unprocessable("A folder can't move into itself.");
  }

  const decisions = await answers(
    event,
    [
      { permission: "resource:move", place: resource.place },
      { permission: "resource:move", place: to.place },
    ],
    { fresh: true },
  );
  if (!decisions.every(({ allowed }) => allowed)) {
    throw forbidden("Moving needs the right to move both this resource and where it goes.");
  }

  const place = placeKey([[resource.kind, resource.id]], { under: to.place });
  if (place !== resource.place) await moveResource(resource.place, place);

  return { ...resource, place };
});

function moveResource(from: string, to: string): Promise<void> {
  const { after, before } = placeRange(from);
  const start = from.length + 1;

  return inTransaction((run) => {
    for (const table of ["resources", "statements"]) {
      run(
        `UPDATE ${table} SET place = ? || substr(place, ?) WHERE place = ? OR (place > ? AND place < ?)`,
        to,
        start,
        from,
        after,
        before,
      );
    }
  });
}
