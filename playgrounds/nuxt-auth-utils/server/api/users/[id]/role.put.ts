import { createError, defineEventHandler, getRouterParam } from "nuxt/server";
import { validateStatement } from "unauth/z";
import { catalog } from "#unauth/catalog";

export default defineEventHandler(async (event) => {
  await authorize(event, { permission: "user:manage" }, { fresh: true });
  const id = getRouterParam(event, "id", { decode: true })!;
  const { role } = await readFields(event, ["role"]);

  const { issues } = validateStatement(catalog, { kind: "assign", subject: id, value: role });
  if (issues.length > 0 || !Object.hasOwn(catalog.data.presets ?? {}, role)) {
    throw createError({
      status: 422,
      statusText: "Unprocessable Content",
      message: "Choose one of the roles.",
      data: { issues },
    });
  }
  if (!(await replaceRole(id, role))) throw notFound("This user no longer exists.");

  return { id, role };
});
