import { type RequestEvent, getRouterParam } from "nuxt/server";

export async function requireTeamMember(
  event: RequestEvent,
  name: string,
): Promise<{ team: string; person: string }> {
  const { user, org } = await requireOrg(event);
  const team = getRouterParam(event, "id", { decode: true }) ?? "";

  await authorize(event, { permission: "member:manage", place: org.admin }, { fresh: true });

  const [found] = await sql<{ team: string; person: string }>(
    `SELECT t.id AS team, p.id AS person FROM teams t, people p
     WHERE t.id = $1 AND p.name = $2 AND t.org_id = $3 AND p.org_id = $3`,
    [team, name, org.id],
  );
  if (found === undefined) throw unprocessable("No such team or person in this organisation.");
  if (found.person === user.id) throw forbidden("You can't change your own teams.");

  return found;
}
