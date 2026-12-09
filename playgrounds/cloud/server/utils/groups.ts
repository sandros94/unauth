import { type RequestEvent, getRouterParam } from "nuxt/server";

export interface Group {
  id: string;
  name: string;
  place: string;
}

export async function requireManagedGroup(event: RequestEvent, member: string): Promise<Group> {
  const caller = await requireUser(event);
  const id = getRouterParam(event, "id", { decode: true }) ?? "";
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: Group[];
  }>`SELECT id, name, place FROM groups WHERE id = ${id}`;
  const group = rows[0];
  if (group === undefined) throw notFound("No such group.");

  await authorize(event, { permission: "access:manage", place: group.place }, { fresh: true });
  if (member === caller.id) throw forbidden("You can't change your own memberships.");

  return { id: group.id, name: group.name, place: group.place };
}

export async function assertSubject(callerId: string, subject: string): Promise<void> {
  const db = await useDB();
  const { rows } = await db.sql<{ rows: { known: number; own: number }[] }>`SELECT
    EXISTS (SELECT 1 FROM people WHERE id = ${subject}) OR EXISTS (SELECT 1 FROM groups WHERE id = ${subject}) AS known,
    ${subject} = ${callerId} OR EXISTS (SELECT 1 FROM memberships WHERE group_id = ${subject} AND member = ${callerId}) AS own`;
  const row = rows[0];
  if (row === undefined) throw new Error("SELECT EXISTS returned no row.");

  if (row.known !== 1) throw unprocessable("No such person or group.");
  if (row.own === 1) {
    throw forbidden("You can't change access for yourself or for a group you are in.");
  }
}
