import { defineEventHandler, getRouterParam } from "nuxt/server";
import { placeKey } from "unauth/z";

export default defineEventHandler(async (event) => {
  await requireUser(event);
  const body = await readFields(event, ["kind", "name"]);
  const { kind } = body;
  if (kind !== "file" && kind !== "folder") throw unprocessable("Create a file or a folder.");
  const name = body.name.trim();
  if (name === "" || name.length > 80) throw unprocessable("A name holds 1 to 80 characters.");
  const parent = await requireItem(getRouterParam(event, "id") ?? "");
  if (!containers.includes(parent.kind)) throw unprocessable("Create inside a drive or a folder.");

  await authorize(event, {
    permission: kind === "folder" ? "folder:create" : "file:write",
    place: parent.place,
  });

  const id = newId();
  const place = placeKey([[kind, id]], { under: parent.place });
  await sql(
    "INSERT INTO items (id, kind, name, org_id, parent_id, place) VALUES ($1, $2, $3, $4, $5, $6)",
    [id, kind, name, parent.org, parent.id, place],
  );

  return { id, kind, name, place };
});
