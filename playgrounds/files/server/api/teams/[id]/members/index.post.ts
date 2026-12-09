import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { person } = await readFields(event, ["person"]);
  const member = await requireTeamMember(event, person);

  await sql("INSERT INTO memberships (team_id, member) VALUES ($1, $2) ON CONFLICT DO NOTHING", [
    member.team,
    member.person,
  ]);

  return member;
});
