import { createError } from "nuxt/server";
import type { PlaceKey, Rule } from "unauth/z";
import { query } from "./storage";

export interface Facts {
  place: PlaceKey;
  rules: Rule[];
}
export function evidence(name: string, { rules }: Facts, at = Date.now() / 1000) {
  const subject = `user:${name}`;
  const teams = new Set(
    rules.map((rule) => String(rule.subject)).filter((source) => source.startsWith("team:")),
  );
  return { subject, rules, links: Array.from(teams, (team) => [subject, team] as const), at };
}

export function readAdmin(name: string) {
  return query<{ facts: Facts; version: string; member: boolean }>(
    `SELECT jsonb_build_object('facts',facts($1,'admin'),'version',version::text,'member',coalesce((SELECT member FROM people WHERE name=$1),false))::text AS result FROM revision`,
    [name],
  );
}
export function forbidden(): never {
  throw createError({ status: 403, message: "You can't make this change or open this section." });
}
export function invalid(): never {
  throw createError({ status: 400, message: "Check the item, person and values you entered." });
}
export function missing(): never {
  throw createError({ status: 404, message: "This item isn't available." });
}
