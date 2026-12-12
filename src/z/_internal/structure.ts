import type { CompiledCatalog, Structure } from "./compiled.ts";
import { catalogInvalid, placeOutside } from "./errors.ts";
import { isToken } from "./grammar.ts";
import { assertKey, levelsOf } from "./keys.ts";

export function compileStructure(
  places: false | Readonly<Record<string, readonly string[]>> | undefined,
): Structure {
  for (const [parent, children] of Object.entries(places || {})) {
    if (parent !== "/" && parent !== "*" && !isToken(parent)) throw levelInvalid("places", parent);
    for (const child of children) {
      if (!isToken(child)) throw levelInvalid(`places.${parent}`, child);
    }
  }
  const structure = structureOf(places);
  if (structure.kind !== "declared") return structure;
  if (structure.levels.size === 0) {
    throw catalogInvalid("The catalog's places declare no level.", {
      reason: "places",
      at: "places",
    });
  }
  const reachable = reach(structure.under, structure.anywhere);
  for (const parent of structure.under.keys()) {
    if (parent !== "/" && !reachable.has(parent)) {
      throw catalogInvalid("The catalog puts levels under a level that sits nowhere.", {
        reason: "places",
        at: `places.${parent}`,
        value: parent,
      });
    }
  }
  return structure;
}

export function structureOf(
  places: false | Readonly<Record<string, readonly string[]>> | undefined,
): Structure {
  if (places === undefined) return { kind: "open" };
  if (places === false) return { kind: "none" };
  const under = new Map<string, Set<string>>();
  const anywhere = new Set<string>();
  const levels = new Set<string>();
  for (const [parent, children] of Object.entries(places)) {
    for (const child of children) levels.add(child);
    if (parent === "*") for (const child of children) anywhere.add(child);
    else if (children.length > 0) under.set(parent, new Set(children));
  }
  return { kind: "declared", levels, under, anywhere };
}

export function fits(catalog: CompiledCatalog, key: string): boolean {
  const structure = catalog.structure;
  if (structure.kind === "open") return true;
  if (structure.kind === "none") return key === "/";
  let parent = "/";
  for (const level of levelsOf(key)) {
    if (!structure.anywhere.has(level) && !structure.under.get(parent)?.has(level)) return false;
    parent = level;
  }
  return true;
}

export function assertFits(catalog: CompiledCatalog, key: string): string {
  if (!fits(catalog, key)) throw placeOutside(key);
  return key;
}

export function checkPlace(catalog: CompiledCatalog, place: unknown): string {
  return assertFits(catalog, place === undefined ? "/" : assertKey(place));
}

function levelInvalid(at: string, value: string) {
  return catalogInvalid("The catalog names a level that is not a token.", {
    reason: "token",
    at,
    value,
  });
}

function reach(
  under: ReadonlyMap<string, ReadonlySet<string>>,
  anywhere: ReadonlySet<string>,
): Set<string> {
  const seen = new Set<string>();
  const queue = ["/"];
  for (let next = queue.pop(); next !== undefined; next = queue.pop()) {
    for (const child of [...(under.get(next) ?? []), ...anywhere]) {
      if (!seen.has(child)) {
        seen.add(child);
        queue.push(child);
      }
    }
  }
  return seen;
}
