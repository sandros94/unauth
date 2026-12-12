import { isRecord } from "../../../_internal/shared.ts";
import { isPattern, isPermission, isRoleName } from "../grammar.ts";
import type { ReadTimes } from "../time.ts";
import {
  POSITION,
  assertIssued,
  isIndex,
  own,
  ownList,
  basesOf,
  readDefinition,
  readEntryMembers,
  readHead,
  readItems,
  readKeys,
  shapeError,
} from "./form.ts";

export function assertGrantsSet(grants: unknown, times: ReadTimes): void {
  const head = readHead(grants);
  const set = head.grants;
  basesOf(set);
  const pl = own(set, "pl");
  const places = pl === undefined ? [] : readKeys(pl);
  if (places.includes("/")) throw shapeError(pl);
  const table = readTable(ownList(set, "pm"));
  const permissionAt = (index: number) => table?.[index];
  const ps = definitionNames(own(set, "ps"), permissionAt);
  const sr = definitionNames(own(set, "sr"), permissionAt);
  for (const name of ps) if (sr.has(name)) throw shapeError(name);
  const nt = own(set, "nt");
  if (!isRecord(nt)) throw shapeError(nt);
  const placeOf = (index: number | undefined, item: unknown) => {
    if (index === undefined) return "/";
    const place = places[index];
    if (place === undefined) throw shapeError(item);
    return place;
  };
  for (const name of Object.keys(nt)) {
    const permission = isValue(name, table);
    if (permission === undefined) throw shapeError(name);
    const entry = readEntryMembers(own(nt, name), permission);
    for (const member of MEMBERS) readItems(entry, member, placeOf);
  }
  assertIssued(head, times);
}

export function readTable(table: unknown[] | undefined): string[] | undefined {
  if (table === undefined) return undefined;
  const seen = new Set<string>();
  for (const permission of table) {
    if (!isPermission(permission) || seen.has(permission)) throw shapeError(permission);
    seen.add(permission);
  }
  return [...seen];
}

export function readDefinitions(
  definitions: unknown,
  permissionAt: (index: number) => string | undefined,
): Map<string, string[]> {
  const out = new Map<string, string[]>();
  if (definitions === undefined) return out;
  if (!isRecord(definitions)) throw shapeError(definitions);
  for (const name of Object.keys(definitions)) {
    out.set(name, readDefinition(name, own(definitions, name), permissionAt));
  }
  return out;
}

const MEMBERS = ["a", "d", "x"] as const;

function definitionNames(
  definitions: unknown,
  permissionAt: (index: number) => string | undefined,
): Set<string> {
  return new Set(readDefinitions(definitions, permissionAt).keys());
}

function isValue(name: string, table: readonly string[] | undefined): boolean | undefined {
  if (POSITION.test(name)) {
    const index = Number(name);
    return isIndex(index) && table?.[index] !== undefined ? true : undefined;
  }
  if (isPermission(name)) return table ? undefined : true;
  if (isPattern(name)) return true;
  if (isRoleName(name)) return false;
  return undefined;
}
