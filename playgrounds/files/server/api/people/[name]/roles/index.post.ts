import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { role } = await readFields(event, ["role"]);
  const assignment = await requirePlatformRole(event, role);

  await placeStatement(assignment);

  return assignment;
});
