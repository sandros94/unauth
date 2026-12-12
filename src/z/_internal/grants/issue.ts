import type { Grants, GrantsEntry, GrantsItem, GrantsRoleEntry, StoredRole } from "../../types.ts";
import type { CompiledCatalog } from "../compiled.ts";
import { compareBytes, isPermission, readEntry, sortedUnique } from "../grammar.ts";
import { covers } from "../keys.ts";
import { type RoleBreak, entryMalformed, referenceBreak } from "../roles.ts";
import type { ReadStatement } from "../statements.ts";
import { isLive } from "../time.ts";

export interface IssueInput {
  readonly subject: string;
  readonly bases: readonly string[];
  readonly time: number;
  readonly copies: boolean;
}

export function issueSet(
  catalog: CompiledCatalog,
  stored: ReadonlyMap<string, StoredRole>,
  statements: readonly ReadStatement[],
  input: IssueInput,
): Grants {
  const { subject, time } = input;
  const bases = widest(input.bases);
  const find = (name: string) => catalog.presets.get(name) ?? stored.get(name);
  const checked = new Map<StoredRole, RoleBreak | undefined>();
  const resolves = (name: string) => {
    if (catalog.presets.has(name)) return true;
    const role = stored.get(name);
    return role !== undefined && referenceBreak(find, role, checked) === undefined;
  };
  const kept: ReadStatement[] = [];
  for (const statement of statements) {
    if (!isLive(statement.expiresAt, time)) continue;
    const { place, kind, value } = statement;
    if (!bases.some((base) => covers(place, base) || covers(base, place))) continue;
    if (kind === "assign" && !resolves(value)) continue;
    kept.push(statement);
  }
  const assigned = kept.filter(({ kind }) => kind === "assign").map(({ value }) => value);
  const { ps, sr } = definitionsOf(catalog, stored, assigned, input.copies);

  const bundled = sortedUnique(
    kept
      .filter((statement) => statement.kind === "exclude" && statement.subject !== subject)
      .map((statement) => statement.subject),
  );
  const bundleOf = new Map(bundled.map((group, index) => [group, index + 1]));
  const places = sortedUnique(kept.map((statement) => statement.place).filter(notRoot));
  const placeIndex = new Map(places.map((place, index) => [place, index]));
  const defined = [...ps, ...sr].flatMap(([, entries]) => entries);
  const named = [...kept.map(({ value }) => value), ...defined.map(unprefixed)].filter(
    isPermission,
  );
  const table = ps.size + sr.size > 0 && named.length > 0 ? sortedUnique(named) : undefined;
  const position = new Map(table?.map((permission, index) => [permission, index]));

  const byName = new Map<string, Record<Member, GrantsItem[]>>();
  for (const statement of kept) {
    const { value, kind } = statement;
    const name = String(position.get(value) ?? value);
    let entry = byName.get(name);
    if (!entry) byName.set(name, (entry = { a: [], d: [], x: [] }));
    const member = MEMBERS[kind];
    const bundle =
      member === "d" || statement.subject === subject ? undefined : bundleOf.get(statement.subject);
    entry[member].push(itemOf(placeIndex.get(statement.place), statement.expiresAt, bundle));
  }

  const nt: Record<string, GrantsEntry> = Object.fromEntries(
    [...byName]
      .toSorted(([a], [b]) => compareBytes(a, b))
      .map(([name, items]) => {
        const entry: GrantsEntry = {};
        for (const member of ["a", "d", "x"] as const) {
          if (items[member].length > 0) entry[member] = sortedItems(items[member]);
        }
        return [name, entry];
      }),
  );
  const written = (definitions: Map<string, string[]>) =>
    Object.fromEntries(
      [...definitions]
        .toSorted(([a], [b]) => compareBytes(a, b))
        .map(([name, entries]) => [name, entries.map((entry) => positioned(entry, position))]),
    );
  return {
    v: "1",
    ct: catalog.fingerprint,
    at: time,
    ...(!(bases.length === 1 && bases[0] === "/") && { bs: bases }),
    ...(places.length > 0 && { pl: places }),
    ...(table && { pm: table }),
    ...(ps.size > 0 && { ps: written(ps) }),
    ...(sr.size > 0 && { sr: written(sr) }),
    nt,
  };
}

type Member = "a" | "d" | "x";

const MEMBERS = { allow: "a", assign: "a", deny: "d", exclude: "x" } as const;

function definitionsOf(
  catalog: CompiledCatalog,
  stored: ReadonlyMap<string, StoredRole>,
  assigned: readonly string[],
  copies: boolean,
): { ps: Map<string, string[]>; sr: Map<string, string[]> } {
  const ps = new Map<string, string[]>();
  const sr = new Map<string, string[]>();
  const seen = new Set<string>();
  const queue = [...assigned];
  for (let name = queue.pop(); name !== undefined; name = queue.pop()) {
    if (seen.has(name)) continue;
    seen.add(name);
    const preset = catalog.presetEntries.get(name);
    const role = preset ? undefined : stored.get(name);
    if ((preset && !copies) || (!preset && !role)) continue;
    const entries = sortedUnique(preset ?? role?.entries ?? []);
    for (const entry of entries) {
      const parts = readEntry(entry);
      if (!parts) throw entryMalformed(entry);
      if (parts.kind === "role") queue.push(parts.name);
    }
    (preset ? ps : sr).set(name, entries);
  }
  return { ps, sr };
}

function positioned(entry: string, position: ReadonlyMap<string, number>): GrantsRoleEntry {
  const excluded = entry.startsWith("-");
  const at = position.get(unprefixed(entry));
  if (at === undefined) return entry;
  return excluded ? `-${at}` : at;
}

function unprefixed(entry: string): string {
  return entry.startsWith("-") ? entry.slice(1) : entry;
}

function widest(bases: readonly string[]): string[] {
  const unique = sortedUnique(bases);
  return unique.filter((base) => !unique.some((other) => other !== base && covers(other, base)));
}

function notRoot(place: string): boolean {
  return place !== "/";
}

function itemOf(
  place: number | undefined,
  end: number | undefined,
  bundle: number | undefined,
): GrantsItem {
  const item: GrantsItem = [place ?? null, end ?? null, bundle ?? null];
  while (item.length > 0 && item.at(-1) === null) item.pop();
  return item;
}

function sortedItems(items: readonly GrantsItem[]): GrantsItem[] {
  const unique = new Map(items.map((item) => [JSON.stringify(item), item]));
  return [...unique.values()].toSorted(compareItems);
}

function compareItems(a: GrantsItem, b: GrantsItem): number {
  for (let index = 0; index < 3; index++) {
    const x = a[index] ?? -1;
    const y = b[index] ?? -1;
    if (x !== y) return x - y;
  }
  return 0;
}
