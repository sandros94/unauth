import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const assignment = await requirePlatformRole(event, getRouterParam(event, "role") ?? "");

  if ((await removeStatement(assignment)) === 0) {
    throw notFound("This person doesn't hold this role.");
  }

  return assignment;
});
