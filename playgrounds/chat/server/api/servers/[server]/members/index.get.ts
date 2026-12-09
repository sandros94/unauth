import { createError, defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  await requireUser(event);
  const doc = await requireServer(event, idParam(event, "server"));

  const decisions = await Promise.all(
    MODERATION_PERMISSIONS.map((permission) => could(event, { permission, place: doc.place })),
  );
  if (!decisions.some(({ allowed }) => allowed))
    throw createError({ status: 403, statusText: "Forbidden" });

  return {
    members: Object.entries(doc.members).map(([id, { name, roles }]) => ({ id, name, roles })),
    roles: doc.roles.map(({ id, name }) => ({
      id,
      name,
      assigns: doc.statements.find(
        (statement) =>
          statement.kind === "assign" &&
          statement.subject === groupId(doc.id, id) &&
          statement.place === doc.place,
      )?.value,
      entries: doc.storedRoles.find((role) => role.name === storedRoleName(doc.id, id))?.entries,
    })),
  };
});
