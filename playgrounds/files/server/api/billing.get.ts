import { defineEventHandler } from "nuxt/server";
import { authz, sessionRequire } from "#unauth/server";
import { ADMIN } from "../../shared/catalog";
import { evidence, forbidden, readAdmin } from "../utils/policy";

export default defineEventHandler(async (event) => {
  const { user } = await sessionRequire(event);
  const { member, facts } = await readAdmin(user.name);
  if (!member || !authz.with(evidence(user.name, facts)).can("billing:read", ADMIN)) forbidden();
  return { organisation: "Acme", plan: "Team", invoice: "November 2026", total: "€120.00" };
});
