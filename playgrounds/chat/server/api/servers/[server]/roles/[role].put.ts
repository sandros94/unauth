import { createError, defineEventHandler, readBody } from "nuxt/server";
import { validateRole } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  const { user, doc } = await moderate(event, "role:manage");
  const id = idParam(event, "role");
  const body: { name?: unknown; entries?: unknown } | undefined = await readBody(event);

  if (!Array.isArray(body?.entries)) throw badRequest("A role needs a list of entries.");
  const name = storedRoleName(doc.id, id);
  const existing = doc.roles.find((role) => role.id === id);
  if (existing !== undefined && !doc.storedRoles.some((role) => role.name === name))
    throw badRequest("This role gives a preset, so its entries can't be edited.");
  const { issues, value: role } = validateRole(
    catalog,
    { name, entries: body.entries },
    { roles: doc.storedRoles },
  );
  if (role === undefined)
    throw createError({
      status: 422,
      statusText: "Unprocessable Content",
      message: "These entries don't make a valid role.",
      data: { issues },
    });

  doc.storedRoles = [...doc.storedRoles.filter((held) => held.name !== name), role];
  if (existing === undefined) {
    doc.roles.push({ id, name: typeof body.name === "string" && body.name ? body.name : id });
    placeStatement(doc, {
      kind: "assign",
      subject: groupId(doc.id, id),
      value: name,
      place: doc.place,
    });
  }
  await writeServer(event, doc);
  const refreshed = existing !== undefined && holds(doc, user, groupId(doc.id, id));
  if (refreshed) await refreshGrants(event);

  return { role, refreshed };
});
