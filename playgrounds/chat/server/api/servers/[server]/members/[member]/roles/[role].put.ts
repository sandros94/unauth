import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { doc, membership, role } = await moderateMemberRole(event);

  if (!membership.roles.includes(role)) membership.roles.push(role);
  await writeServer(event, doc);
});
