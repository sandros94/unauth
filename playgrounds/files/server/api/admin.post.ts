import { defineEventHandler, readBody } from "nuxt/server";
import { validateRule } from "unauth/z";
import { authz, sessionRequire } from "#unauth/server";
import { ADMIN, ROLES } from "../../shared/catalog";
import { evidence, forbidden, invalid, readAdmin } from "../utils/policy";
import { change, declarations, field } from "../utils/changes";

export default defineEventHandler(async (event) => {
  const { user } = await sessionRequire(event);
  const body = await readBody<Record<string, unknown>>(event);
  const action = field(body?.action);
  const name = field(body.name);
  const { member, facts, version } = await readAdmin(user.name);
  const { can } = authz.with(evidence(user.name, facts));
  if (!member) forbidden();
  if (action === "drive") {
    if (!can("drive:create", ADMIN)) forbidden();
    const id = crypto.randomUUID();
    const subject = `user:${user.name}`;
    validateRule(declarations, {
      kind: "assign",
      subject,
      value: "manager",
      place: authz.place({ org: "acme" }, { drive: id }).key,
    });
    await change(
      version,
      `, drive AS (
     INSERT INTO items(id,kind,parent,name) SELECT $3,'drive','acme',$4 FROM gate RETURNING id
   ) INSERT INTO rules(item,subject,kind,value) SELECT id,$5,'assign','manager' FROM drive RETURNING item`,
      [id, name, subject],
    );
    return { id };
  }
  if (!can("member:manage", ADMIN) || name === user.name) forbidden();
  if (action === "grant" || action === "revoke") {
    const role = ROLES.find((value) => value === body.role);
    if (!role) invalid();
    if (action === "grant") {
      validateRule(declarations, {
        kind: "assign",
        subject: `user:${name}`,
        value: role,
        place: ADMIN,
      });
      await change(
        version,
        `INSERT INTO rules(item,subject,kind,value) SELECT 'admin','user:'||name,'assign',$4 FROM gate,people WHERE member AND name=$3 ON CONFLICT DO NOTHING RETURNING item`,
        [name, role],
      );
    } else {
      await change(
        version,
        `DELETE FROM rules USING gate WHERE subject='user:'||$3 AND item='admin' AND kind='assign' AND value=$4 RETURNING item`,
        [name, role],
      );
    }
  } else if (action === "join" || action === "leave") {
    const team = field(body.team);
    if (action === "join") {
      await change(
        version,
        `INSERT INTO memberships(person,team) SELECT name,id FROM gate,people,teams WHERE member AND name=$3 AND id=$4 ON CONFLICT DO NOTHING RETURNING person`,
        [name, team],
      );
    } else {
      await change(
        version,
        `DELETE FROM memberships USING gate WHERE person=$3 AND team=$4 RETURNING person`,
        [name, team],
      );
    }
  } else invalid();
  return { id: name };
});
