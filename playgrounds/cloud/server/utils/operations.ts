import type { User } from "#unauth/server";
import type { Resource } from "#shared/types/cloud";

export interface Operation {
  id: number;
  kind: "build" | "deploy";
  actor: string;
  at: number;
}

export async function startOperation(
  resource: Resource,
  kind: Operation["kind"],
  actor: User,
): Promise<Operation> {
  const at = Date.now();
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: { id: number }[];
  }>`INSERT INTO operations (resource_id, kind, actor, at) VALUES (${resource.id}, ${kind}, ${actor.id}, ${at}) RETURNING id`;
  const operation = rows[0];
  if (operation === undefined) throw new Error("INSERT ... RETURNING returned no row.");

  return { id: operation.id, kind, actor: actor.name, at };
}
