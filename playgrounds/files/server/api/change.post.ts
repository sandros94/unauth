import { defineEventHandler, readBody } from "nuxt/server";
import { validateRule } from "unauth/z";
import { authz, sessionRequire } from "#unauth/server";
import { SHARES } from "../../shared/catalog";
import { evidence, forbidden, invalid, missing, type Facts } from "../utils/policy";
import { change, declarations, field } from "../utils/changes";
import { query } from "../utils/storage";

interface Selection {
  kind: "drive" | "folder" | "file";
  facts: Facts;
}

export default defineEventHandler(async (event) => {
  const {
    user: { name },
  } = await sessionRequire(event);
  const body = await readBody<Record<string, unknown>>(event);
  const id = field(body?.id, 36);
  const action = field(body.action);
  const to = action === "move" ? field(body.to, 36) : null;
  const sharing = action === "share" || action === "unshare";
  const subject = sharing ? field(body.subject) : null;
  const { current, destination, version, recipient, self } = await readSelection(name, {
    id,
    to,
    subject,
  });
  if (!current) missing();
  const { facts, kind } = current;
  const at = Date.now() / 1000;
  const { can } = authz.with(evidence(name, facts, at));
  if (!can("file:read", facts.place)) missing();
  const ends = [...facts.rules, ...(destination?.facts.rules ?? [])].flatMap((rule) =>
    rule.expiresAt !== undefined && rule.expiresAt > at ? [rule.expiresAt] : [],
  );
  const apply = (sql: string, params: string[]) =>
    change(version, sql, params, ends.length ? Math.min(...ends) : undefined);

  if (sharing && subject) {
    if (!can("file:share", facts.place) || self) forbidden();
    const role = SHARES.find((value) => value === body.role);
    if (!role || !recipient) invalid();
    if (role === "manager" && !can("drive:manage", facts.place)) forbidden();
    if (action === "share") {
      const duration = body.endsIn;
      if (
        duration !== undefined &&
        (typeof duration !== "number" ||
          !Number.isSafeInteger(duration) ||
          duration < 1 ||
          duration > 31536000)
      )
        invalid();
      const expiresAt = duration === undefined ? undefined : at + duration;
      validateRule(
        declarations,
        { kind: "assign", subject, value: role, place: facts.place, expiresAt },
        { at },
      );
      if (expiresAt) ends.push(expiresAt);
      await apply(
        `INSERT INTO rules(item,subject,kind,value,ends) SELECT $3,$4,'assign',$5,nullif($6,'')::double precision FROM gate
       ON CONFLICT(item,subject,kind,value) DO UPDATE SET ends=excluded.ends RETURNING item`,
        [id, subject, role, String(expiresAt ?? "")],
      );
    } else {
      await apply(
        `DELETE FROM rules USING gate WHERE item=$3 AND subject=$4 AND kind='assign' AND value=$5 RETURNING item`,
        [id, subject, role],
      );
    }
  } else if (action === "move" && to) {
    if (!can("file:write", facts.place)) forbidden();
    if (!destination) missing();
    const target = destination.facts;
    const access = authz.with(evidence(name, target, at));
    if (!access.can("file:read", target.place) || !access.can("file:write", target.place))
      forbidden();
    if (
      kind === "drive" ||
      destination.kind === "file" ||
      id === to ||
      target.place.startsWith(`${facts.place}/`)
    )
      invalid();
    await apply(`UPDATE items SET parent=$4 FROM gate WHERE id=$3 RETURNING id`, [id, to]);
  } else if (action === "folder" || action === "file") {
    if (kind === "file") invalid();
    if (!can(action === "folder" ? "folder:create" : "file:write", facts.place)) forbidden();
    const child = crypto.randomUUID();
    await apply(
      `INSERT INTO items(id,kind,parent,name) SELECT $3,$4,$5,$6 FROM gate RETURNING id`,
      [child, action, id, field(body.name)],
    );
    return { id: child };
  } else if (action === "save" || action === "comment") {
    if (kind !== "file") invalid();
    if (action === "save") {
      if (!can("file:write", facts.place)) forbidden();
      if (typeof body.text !== "string" || body.text.length > 4000 || body.text.includes("\0"))
        invalid();
      await apply(`UPDATE items SET content=$4 FROM gate WHERE id=$3 RETURNING id`, [
        id,
        body.text,
      ]);
    } else {
      if (!can("file:comment", facts.place)) forbidden();
      await apply(`INSERT INTO comments(item,author,body) SELECT $3,$4,$5 FROM gate RETURNING id`, [
        id,
        name,
        field(body.text, 500),
      ]);
    }
  } else invalid();
  return { id };
});

function readSelection(
  name: string,
  { id, to, subject }: { id: string; to: string | null; subject: string | null },
) {
  return query<{
    version: string;
    current: Selection | null;
    destination: Selection | null;
    self: boolean;
    recipient: boolean;
  }>(
    `WITH selected AS (
  SELECT id,jsonb_build_object('kind',kind,'facts',facts($1,id)) AS selection FROM items WHERE id IN ($2,$3) AND kind IN ('drive','folder','file')
 ) SELECT jsonb_build_object('version',version::text,
  'current',(SELECT selection FROM selected WHERE id=$2),'destination',(SELECT selection FROM selected WHERE id=$3),
  'self',$4::text='user:'||$1 OR EXISTS(SELECT 1 FROM memberships WHERE person=$1 AND 'team:'||team=$4),
  'recipient',EXISTS(SELECT 1 FROM teams WHERE 'team:'||id=$4) OR EXISTS(SELECT 1 FROM people WHERE 'user:'||name=$4)
 )::text AS result FROM revision`,
    [name, id, to, subject],
  );
}
