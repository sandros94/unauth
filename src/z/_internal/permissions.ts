import type { CompiledCatalog } from "./compiled.ts";
import { malformed, permissionUnknown, questionInvalid } from "./errors.ts";
import { isPattern } from "./grammar.ts";

export function expand(catalog: CompiledCatalog, pattern: string): ReadonlySet<string> {
  if (pattern === "*") return catalog.permissions;
  const colon = pattern.indexOf(":");
  if (colon < 0) return EMPTY;
  const resource = pattern.slice(0, colon);
  const action = pattern.slice(colon + 1);
  if (resource === "*") return catalog.byAction.get(action) ?? EMPTY;
  if (action === "*") return catalog.byResource.get(resource) ?? EMPTY;
  return catalog.permissions.has(pattern) ? new Set([pattern]) : EMPTY;
}

export function implied(catalog: CompiledCatalog, permission: string): ReadonlySet<string> {
  return catalog.implies.get(permission) ?? EMPTY;
}

export function implying(catalog: CompiledCatalog, permission: string): ReadonlySet<string> {
  return catalog.impliedBy.get(permission) ?? EMPTY;
}

export function blocking(catalog: CompiledCatalog, permission: string): Set<string> {
  return new Set([permission, ...implied(catalog, permission)]);
}

export function wanted(catalog: CompiledCatalog, permission: string): Set<string> {
  return new Set([permission, ...implying(catalog, permission)]);
}

export function removed(catalog: CompiledCatalog, pattern: string): Set<string> {
  const out = new Set<string>();
  for (const permission of expand(catalog, pattern)) {
    out.add(permission);
    for (const above of implying(catalog, permission)) out.add(above);
  }
  return out;
}

export function down(catalog: CompiledCatalog, permission: string): Set<string> {
  const out = new Set<string>();
  for (const satisfying of wanted(catalog, permission)) {
    out.add(satisfying);
    for (const below of implied(catalog, satisfying)) out.add(below);
  }
  return out;
}

export function spellings(permission: string): [string, string, string, string] {
  const colon = permission.indexOf(":");
  return [permission, `${permission.slice(0, colon)}:*`, `*:${permission.slice(colon + 1)}`, "*"];
}

export function isSpellingOf(value: unknown, permissions: ReadonlySet<string>): boolean {
  if (typeof value !== "string") return false;
  if (value === "*") return permissions.size > 0;
  if (permissions.has(value)) return true;
  const colon = value.indexOf(":");
  if (colon < 0) return false;
  const resource = value.slice(0, colon);
  const action = value.slice(colon + 1);
  if (resource !== "*" && action !== "*") return false;
  for (const permission of permissions) {
    const at = permission.indexOf(":");
    if (
      resource === "*" ? permission.slice(at + 1) === action : permission.slice(0, at) === resource
    ) {
      return true;
    }
  }
  return false;
}

export function assertQuestionPermission(catalog: CompiledCatalog, value: unknown): string {
  if (!isPattern(value)) {
    throw malformed("The permission is not written in its one form.", {
      what: "permission",
      value,
    });
  }
  if (value.includes("*")) throw questionInvalid("wildcard");
  if (!catalog.permissions.has(value)) throw permissionUnknown(value);
  return value;
}

export function assertPattern(catalog: CompiledCatalog, value: unknown): string {
  if (!isPattern(value)) {
    throw malformed("The permission is not written in its one form.", { what: "pattern", value });
  }
  if (expand(catalog, value).size === 0) throw permissionUnknown(value);
  return value;
}

const EMPTY: ReadonlySet<string> = new Set();
