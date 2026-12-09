import { defineEventHandler, getRouterParam } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const member = await requireTeamMember(event, getRouterParam(event, "person") ?? "");

  const pg = await usePGlite();
  const { affectedRows } = await pg.query(
    "DELETE FROM memberships WHERE team_id = $1 AND member = $2",
    [member.team, member.person],
  );
  if (!affectedRows) throw notFound("This person isn't in the team.");

  return member;
});
