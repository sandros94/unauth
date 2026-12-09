import { createError, defineEventHandler, getRouterParam, readBody } from "nuxt/server";
import { validateRole } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "user:manage" }, { fresh: true });
  const body: { entries?: unknown } | undefined = await readBody(event);

  const roles = await storedRoles(event);
  const { issues, value: role } = validateRole(
    catalog,
    { name: getRouterParam(event, "name", { decode: true }), entries: body?.entries },
    { roles },
  );
  if (role === undefined)
    throw createError({
      status: 422,
      message: "A role needs a name and entries that are permissions or roles.",
      data: { issues },
    });

  await saveRole(event, role);

  return { role };
});
