import type { Item, ItemKind } from "#shared/types/files";

export interface ItemRow extends Item {
  org: string;
  parent: string | null;
}

export const containers: readonly ItemKind[] = ["drive", "folder"];

export async function readItems(ids: readonly string[]): Promise<Map<string, ItemRow>> {
  const rows = await sql<ItemRow>(
    `SELECT id, kind, name, place, org_id AS org, parent_id AS parent
     FROM items WHERE id = ANY($1::text[])`,
    [ids],
  );

  return new Map(rows.map((row) => [row.id, row]));
}

export async function requireItem(id: string): Promise<ItemRow> {
  const item = (await readItems([id])).get(id);
  if (item === undefined) throw notFound("No such item.");

  return item;
}

export function toItem(row: Item): Item {
  return { id: row.id, kind: row.kind, name: row.name, place: row.place };
}

export function newId(): string {
  return `x${crypto.randomUUID().replaceAll("-", "").slice(0, 10)}`;
}
