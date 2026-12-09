import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  event.res.headers.set("cache-control", "no-store");
  const { org } = await requireOrg(event);

  await authorize(event, { permission: "billing:read", place: org.admin });

  return { org: org.name, plan: "Team", invoice: { period: "2026-11", total: "120.00 EUR" } };
});
