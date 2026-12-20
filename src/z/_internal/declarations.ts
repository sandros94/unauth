import { isRecord } from "../../_internal/shared.ts";
import { type UnauthErrorCauseMap, UnauthError } from "../../error.ts";
import { orderDependencies } from "./dependencies.ts";
import { isWord } from "./vocabulary.ts";

type Issue = UnauthErrorCauseMap["ERR_AUTHZ_CATALOG_INVALID"];

export function invalidDeclaration(at: string, reason: Issue["reason"], value?: string): never {
  const cause: Issue = { at, reason, value };
  throw new UnauthError(
    `Invalid catalog at ${at}: ${reason}${value === undefined ? "" : ` (${value})`}.`,
    "ERR_AUTHZ_CATALOG_INVALID",
    { cause, status: 400 },
  );
}

export function declarationMap(data: unknown, at: string): Record<string, unknown> {
  if (!isRecord(data)) invalidDeclaration(at, "shape");
  const prototype: unknown = Object.getPrototypeOf(data);
  if (prototype !== null && prototype !== Object.prototype) invalidDeclaration(at, "shape");
  return data;
}

export function strings(data: unknown, at: string): string[] {
  if (!Array.isArray(data)) invalidDeclaration(at, "shape");
  const values: string[] = [];
  for (const value of data) {
    if (typeof value !== "string") invalidDeclaration(at, "shape");
    values.push(value);
  }
  return values;
}

export function lists(data: unknown, at: string): Map<string, string[]> {
  const result = new Map<string, string[]>();
  if (data === undefined) return result;
  for (const [name, raw] of Object.entries(declarationMap(data, at))) {
    result.set(name, [...new Set(strings(raw, `${at}.${name}`))]);
  }
  return result;
}

export function ordered(graph: ReadonlyMap<string, readonly string[]>, at: string): string[] {
  const result = orderDependencies(graph);
  if ("cycle" in result) invalidDeclaration(at, "cycle", result.cycle);
  return result.order;
}

export function frozenLists<T extends string>(
  graph: ReadonlyMap<string, T[]>,
): Readonly<Record<string, readonly T[]>> {
  const entries = [];
  for (const [name, values] of graph) entries.push([name, Object.freeze(values)] as const);
  return Object.freeze(Object.fromEntries(entries));
}

export function placeRules(data: unknown): false | Readonly<Record<string, readonly string[]>> {
  if (data === false) return false;
  const levels = lists(data, "places");
  for (const [parent, children] of levels) {
    if (parent !== "/" && parent !== "*" && !isWord(parent))
      invalidDeclaration("places", "syntax", parent);
    for (const child of children) {
      if (!isWord(child)) invalidDeclaration(`places.${parent}`, "syntax", child);
    }
    if (!children.length) levels.delete(parent);
  }
  if (!levels.size) invalidDeclaration("places", "empty");

  // Level names can recur. Only the paths from the root describe actual places.
  const reached = new Set(["/", "*"]);
  for (const parent of reached) {
    for (const child of levels.get(parent) ?? []) reached.add(child);
  }
  for (const parent of levels.keys()) {
    if (!reached.has(parent)) invalidDeclaration("places", "unreachable", parent);
  }
  return frozenLists(levels);
}
