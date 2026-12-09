import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { doc, membership, role } = await moderateMemberRole(event);

  membership.roles = membership.roles.filter((held) => held !== role);
  await writeServer(event, doc);
});
