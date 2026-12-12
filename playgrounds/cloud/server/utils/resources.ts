import type { Resource, ResourceKind } from "#shared/types/cloud";

export async function readResources(ids: readonly string[]): Promise<Map<string, Resource>> {
  const db = await useDB();
  const { rows } = await db.sql<{
    rows: Resource[];
  }>`SELECT id, kind, name, place FROM resources WHERE id IN (SELECT value FROM json_each(${JSON.stringify(ids)}))`;

  return new Map(rows.map((row) => [row.id, toResource(row)]));
}

export async function requireResource(id: string, kind?: ResourceKind): Promise<Resource> {
  const resource = (await readResources([id])).get(id);
  if (resource === undefined || (kind !== undefined && resource.kind !== kind)) {
    throw notFound(`No such ${kind ?? "resource"}.`);
  }

  return resource;
}

export function toResource(row: Resource): Resource {
  return { id: row.id, kind: row.kind, name: row.name, place: row.place };
}
