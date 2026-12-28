import { defineEventHandler, getQuery } from "nuxt/server";
import { authz, sessionRequire } from "#unauth/server";
import { ADMIN } from "../../shared/catalog";
import { evidence, forbidden, invalid, type Facts } from "../utils/policy";
import { query } from "../utils/storage";

export default defineEventHandler(async (event) => {
  const { user } = await sessionRequire(event);
  const { page = "0" } = getQuery(event);
  if (typeof page !== "string" || !/^\d{1,5}$/.test(page)) invalid();
  const { facts, member, people, teams } = await readPeople(user.name, Number(page) * 20);
  if (!member || !authz.with(evidence(user.name, facts)).can("member:manage", ADMIN)) forbidden();
  return { people, teams, page: Number(page) };
});

function readPeople(name: string, offset: number) {
  return query<{
    member: boolean;
    facts: Facts;
    people: { name: string; roles: string[]; teams: string[] }[];
    teams: string[];
  }>(
    `WITH members AS (
  SELECT name FROM people WHERE member ORDER BY name LIMIT 20 OFFSET $2::int
 ) SELECT jsonb_build_object('facts',facts($1,'admin'),'member',(SELECT member FROM people WHERE name=$1),
  'teams',ARRAY(SELECT id FROM teams ORDER BY id),
  'people',ARRAY(SELECT jsonb_build_object('name',m.name,
    'roles',ARRAY(SELECT value FROM rules WHERE item='admin' AND subject='user:'||m.name AND kind='assign'),
    'teams',ARRAY(SELECT team FROM memberships WHERE person=m.name ORDER BY team)) FROM members m ORDER BY m.name)
 )::text AS result`,
    [name, String(offset)],
  );
}
