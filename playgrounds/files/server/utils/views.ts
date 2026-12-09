import type { Question } from "unauth/z";
import type { Permission, User } from "#unauth/server";
import type { Folder, Home, Item } from "#shared/types/files";

export type Readable = (questions: Question<Permission>[]) => Promise<boolean[]>;

export async function readHome(user: User, readable: Readable): Promise<Home> {
  const rows = await sql<ViewRow>(
    `SELECT 'drive' AS role, i.id, i.kind, i.name, i.place FROM items i
       JOIN people p ON p.org_id = i.org_id WHERE p.id = $1 AND i.kind = 'drive'
     UNION ALL
     SELECT 'shared', i.id, i.kind, i.name, i.place FROM items i
       WHERE i.kind <> 'drive' AND i.place IN (
         SELECT place FROM statements WHERE subject = $1 AND kind IN ('allow', 'assign')
           AND (expires_at IS NULL OR expires_at > $2))
     UNION ALL
     SELECT 'org', o.id, 'org', o.name, o.place FROM orgs o
       JOIN people p ON p.org_id = o.id WHERE p.id = $1`,
    [user.id, seconds()],
  );
  const org = rows.find(({ role }) => role === "org");
  const drives = rows.filter(({ role }) => role === "drive");
  const shared = rows.filter(({ role }) => role === "shared");

  const shown = await visible(readable, [...drives, ...shared]);

  return {
    org: org === undefined ? null : { id: org.id, name: org.name },
    drives: drives.filter((item) => shown.has(item.place)).map(toItem),
    shared: shared.filter((item) => shown.has(item.place)).map(toItem),
  };
}

export async function readFolder(user: User, id: string, readable: Readable): Promise<Folder> {
  const rows = await sql<ViewRow>(
    `WITH target AS (SELECT * FROM items WHERE id = $2 AND kind IN ('drive', 'folder'))
     SELECT 'self' AS role, id, kind, name, place FROM target
     UNION ALL
     SELECT 'parent', i.id, i.kind, i.name, i.place FROM items i
       JOIN target ON i.id = target.parent_id
     UNION ALL
     SELECT 'child', i.id, i.kind, i.name, i.place FROM items i
       JOIN target ON i.parent_id = target.id
     UNION ALL
     SELECT DISTINCT 'held', target.id, target.kind, s.value, target.place FROM statements s
       JOIN target ON s.place = target.place
       WHERE s.kind = 'assign' AND (s.expires_at IS NULL OR s.expires_at > $3)
         AND (s.subject = $1 OR s.subject IN (SELECT team_id FROM memberships WHERE member = $1))`,
    [user.id, id, seconds()],
  );
  const folder = rows.find(({ role }) => role === "self");
  if (folder === undefined) throw notFound("No such folder.");
  const parent = rows.find(({ role }) => role === "parent");
  const children = rows
    .filter(({ role }) => role === "child")
    .toSorted((a, b) =>
      a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind < b.kind ? 1 : -1,
    );

  const shown = await visible(readable, [folder, ...(parent ? [parent] : []), ...children]);
  if (!shown.has(folder.place)) throw forbidden("This folder isn't shared with you.");

  return {
    folder: toItem(folder),
    parent: parent && shown.has(parent.place) ? toItem(parent) : null,
    items: children.filter((item) => shown.has(item.place)).map(toItem),
    roles: rows.filter(({ role }) => role === "held").map(({ name }) => name),
  };
}

interface ViewRow extends Item {
  role: "drive" | "shared" | "self" | "parent" | "child" | "held" | "org";
}

async function visible(readable: Readable, items: Item[]): Promise<Set<string>> {
  const answers = await readable(
    items.map(({ place }) => ({ permission: "file:read" as const, place })),
  );

  return new Set(items.filter((_, index) => answers[index]).map(({ place }) => place));
}
