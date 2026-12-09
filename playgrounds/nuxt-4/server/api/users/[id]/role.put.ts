import { createError, defineEventHandler, getRouterParam, readBody } from "nuxt/server";
import { validateStatement } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "user:manage" }, { fresh: true });
  const caller = await requireUser(event);
  const body: { role?: unknown } | undefined = await readBody(event);

  const { issues, value: statement } = validateStatement(catalog, {
    kind: "assign",
    subject: getRouterParam(event, "id", { decode: true }),
    value: body?.role,
    place: "/",
  });
  if (statement === undefined)
    throw createError({ status: 422, message: "Choose one of the roles.", data: { issues } });

  await replaceRole(statement);
  if (statement.subject === caller.id) await refreshGrants(event);

  return { id: statement.subject, role: statement.value };
});
