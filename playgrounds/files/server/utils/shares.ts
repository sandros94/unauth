import { type RequestEvent, getRouterParam } from "nuxt/server";
import type { Question } from "unauth/z";
import type { Permission } from "#unauth/server";

export interface ShareTarget {
  item: ItemRow;
  subject: string;
  role: ShareRole;
  body: Record<string, unknown>;
}

export async function requireShareTarget(event: RequestEvent): Promise<ShareTarget> {
  const caller = await requireUser(event);
  const body = await readFields(event, ["subject", "role"]);
  const role = shareRoles.find((name) => name === body.role);
  if (role === undefined) throw unprocessable(`A share gives one of ${shareRoles.join(", ")}.`);

  const [row] = await sql<ItemRow & { known: boolean; own: boolean }>(
    `SELECT i.id, i.kind, i.name, i.place, i.org_id AS org, i.parent_id AS parent,
       EXISTS (SELECT 1 FROM people WHERE id = $2) OR EXISTS (SELECT 1 FROM teams WHERE id = $2) AS known,
       $2 = $3 OR EXISTS (SELECT 1 FROM memberships WHERE team_id = $2 AND member = $3) AS own
     FROM items i WHERE i.id = $1`,
    [getRouterParam(event, "id") ?? "", body.subject, caller.id],
  );
  if (row === undefined) throw notFound("No such item.");

  const questions: Question<Permission>[] = [{ permission: "file:share", place: row.place }];
  if (role === "manager") questions.push({ permission: "drive:manage", place: row.place });
  const decisions = await answers(event, questions, { fresh: true });
  if (!decisions.every(({ allowed }) => allowed)) {
    throw forbidden(
      role === "manager"
        ? "Making someone a manager needs the right to share and to manage this drive."
        : "You may not share this item.",
    );
  }
  if (!row.known) throw unprocessable("No such person or team.");
  if (row.own) throw forbidden("You can't share with yourself or with a team you are in.");

  const { known: _known, own: _own, ...item } = row;

  return { item, subject: body.subject, role, body };
}
