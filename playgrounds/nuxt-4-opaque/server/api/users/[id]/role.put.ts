import { createError, defineEventHandler, getRouterParam, readBody } from "nuxt/server";
import { validateStatement } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "user:manage" }, { fresh: true });
  const body: { role?: unknown } | undefined = await readBody(event);

  const roles = typeof body?.role === "string" ? await storedRoles(event, body.role) : [];
  const { issues, value: statement } = validateStatement(
    catalog,
    {
      kind: "assign",
      subject: getRouterParam(event, "id", { decode: true }),
      value: body?.role,
      place: "/",
    },
    { roles },
  );
  if (statement === undefined)
    throw createError({ status: 422, message: "Choose one of the roles.", data: { issues } });

  await replaceRole(event, statement);

  return { id: statement.subject, role: statement.value };
});
