import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { item, subject, role } = await requireShareTarget(event);

  const share = { kind: "assign" as const, subject, value: role, place: item.place };
  if ((await removeStatement(share)) === 0) throw notFound("No such share on this item.");

  return share;
});
