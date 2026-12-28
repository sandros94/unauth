import { defineEventHandler, getQuery } from "nuxt/server";
import type { Grants, PlaceKey } from "unauth/z";
import { authz, sessionRequire } from "#unauth/server";
import { evidence, invalid, missing, type Facts } from "../utils/policy";
import { query, snapshot } from "../utils/storage";

const controls = [
  "file:read",
  "file:write",
  "file:comment",
  "file:share",
  "folder:create",
  "drive:manage",
] as const;
interface Item {
  id: string;
  name: string;
  kind: "drive" | "folder" | "file";
}
interface Candidate extends Item {
  facts: Facts;
}
interface Cached extends Item {
  place: PlaceKey;
  grants: Grants;
}
interface Page {
  current: (Candidate & { content: string }) | null;
  items: Candidate[];
  comments: { author: string; text: string }[];
}

export default defineEventHandler(async (event) => {
  const {
    user: { name },
  } = await sessionRequire(event);
  const { id, page = "0", mode = "open" } = getQuery(event);
  if (
    typeof id !== "string" ||
    !/^[a-z0-9-]{1,36}$/.test(id) ||
    typeof page !== "string" ||
    !/^\d{1,5}$/.test(page) ||
    (mode !== "open" && mode !== "move")
  )
    invalid();
  const home = id === "home";
  const move = mode === "move";
  if (move && home) invalid();
  const subject = `user:${name}`;
  const cache = ({ facts, id: key, name: title, kind }: Candidate): Cached => ({
    id: key,
    name: title,
    kind,
    place: facts.place,
    grants: authz.issue(evidence(name, facts), [{ permissions: controls, target: facts.place }]),
  });
  return snapshot(
    `page:${name}:${id}:${mode}:${page}`,
    async () => {
      const { current, items, comments } = await readPage(name, id, {
        move,
        home,
        offset: Number(page) * 20,
      });
      if (!home && !current) missing();
      return {
        current: current ? cache(current) : null,
        content: current?.content,
        items: items.map(cache),
        comments,
      };
    },
    ({ current, items, comments, content }) => {
      if (!home && current?.id !== id)
        throw new Error("The requested item is missing from this snapshot.");
      const at = Date.now() / 1000;
      const check = (item: Cached) => authz.with({ subject, grants: item.grants, at }).can;
      const decisions = [];
      if (current) {
        const answers = check(current)(controls, current.place);
        if (answers[0] === false || (move && answers[1] === false)) missing();
        if (answers.includes(undefined)) return;
        for (const [index, permission] of controls.entries()) {
          decisions.push({ permission, place: current.place, allowed: answers[index] === true });
        }
      }
      const visible: Item[] = [];
      for (const child of items) {
        if (
          move &&
          (child.place === current?.place || child.place.startsWith(`${current?.place}/`))
        )
          continue;
        const answers = check(child)(
          move ? ["file:read", "file:write"] : ["file:read"],
          child.place,
        );
        if (answers.includes(false)) continue;
        if (answers.includes(undefined)) return;
        visible.push({ id: child.id, name: child.name, kind: child.kind });
      }
      return {
        id,
        mode,
        page: Number(page),
        more: items.length === 20,
        name: current?.name ?? "My drives",
        kind: current?.kind,
        place: current?.place,
        content,
        comments,
        items: visible,
        access: { decisions },
      };
    },
  );
});

function readPage(
  name: string,
  id: string,
  { home, move, offset }: { home: boolean; move: boolean; offset: number },
) {
  return query<Page>(
    `WITH current_item AS (
   SELECT id,name,kind,parent,CASE WHEN $4='move' THEN '' ELSE content END AS content FROM items WHERE id=$2 AND kind IN ('drive','folder','file')
 ), candidates AS (
   SELECT i.id,i.name,i.kind FROM items i WHERE CASE $4::text
     WHEN 'home' THEN (i.kind='drive' OR EXISTS (SELECT 1 FROM rules r WHERE r.item=i.id AND r.subject='user:'||$1 AND r.kind='assign' AND (r.ends IS NULL OR r.ends>$5::double precision)))
     WHEN 'move' THEN i.kind IN ('drive','folder') AND i.id IS DISTINCT FROM (SELECT parent FROM current_item)
     ELSE i.parent=$2 END ORDER BY i.id LIMIT 20 OFFSET $3::int
 ), recent AS (
   SELECT author,body AS text FROM comments WHERE item=$2 AND $4<>'move' ORDER BY id DESC LIMIT 20
 ) SELECT jsonb_build_object(
   'current',(SELECT (to_jsonb(c)-'parent')||jsonb_build_object('facts',facts($1,c.id)) FROM current_item c),
   'items',coalesce((SELECT jsonb_agg(to_jsonb(i)||jsonb_build_object('facts',facts($1,i.id)) ORDER BY i.id) FROM candidates i),'[]'::jsonb),
   'comments',coalesce((SELECT jsonb_agg(to_jsonb(r)) FROM recent r),'[]'::jsonb)
 )::text AS result`,
    [name, id, String(offset), home ? "home" : move ? "move" : "open", String(Date.now() / 1000)],
  );
}
