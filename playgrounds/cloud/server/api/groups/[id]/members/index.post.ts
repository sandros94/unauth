import { defineEventHandler } from "nuxt/server";

export default defineEventHandler(async (event) => {
  const { member } = await readFields(event, ["member"]);
  const group = await requireManagedGroup(event, member);

  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { member: string }[];
  }>`INSERT INTO memberships (group_id, member) SELECT ${group.id}, id FROM people WHERE id = ${member} ON CONFLICT DO NOTHING RETURNING member`;
  if (rows.length === 0) await assertPerson(member);

  return { group: group.id, member };
});

async function assertPerson(id: string): Promise<void> {
  const db = await useDB();
  const { rows } = await db.sql<{ rows: { id: string }[] }>`SELECT id FROM people WHERE id = ${id}`;
  if (rows.length === 0) throw unprocessable("No such person.");
}
