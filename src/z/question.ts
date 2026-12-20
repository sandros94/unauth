import { type Catalog, indexOfCatalog } from "./catalog.ts";
import { malformed, refuse, unknownPermission } from "./_internal/refuse.ts";
import { isPattern, isPermission, matchingPatterns } from "./_internal/vocabulary.ts";
import type { CatalogData, Permission } from "./types.ts";

/** A portable vocabulary for this permission alone. It does not validate place structure. */
export interface ResolvedQuestion extends Pick<CatalogData, "permissions" | "implies" | "roles"> {
  readonly permission: Permission;
  readonly values: readonly string[];
}

/**
 * Candidate statement values for all three kinds. Matching a value does not decide the question.
 * @throws `ERR_AUTHZ_QUESTION_INVALID`, `ERR_AUTHZ_MALFORMED`, `ERR_AUTHZ_PERMISSION_UNKNOWN`
 * or `ERR_AUTHZ_CATALOG_INVALID`.
 */
export function relatedValues(catalog: Catalog, permission: Permission): string[] {
  return [...candidates(catalog, wanted(catalog, permission))];
}

/**
 * Project the declared arrows and role entries needed to decide one permission in another reader.
 * Use only with the matching rows and a target checked against the full catalog. Never use this
 * projection to validate new statements or answer a different question.
 * @throws The same errors as `relatedValues`.
 */
export function resolveQuestion(catalog: Catalog, permission: Permission): ResolvedQuestion {
  const permissions = wanted(catalog, permission);
  const values = candidates(catalog, permissions);
  const implies = [];
  for (const source of permissions) {
    const edges = catalog.implies?.[source]?.filter((target) => permissions.has(target));
    if (edges?.length) implies.push([source, edges] as const);
  }
  const roles = [];
  for (const name of values) {
    if (!catalog.roles || !Object.hasOwn(catalog.roles, name)) continue;
    const entries = catalog.roles[name]?.filter((entry) =>
      values.has(entry.startsWith("-") ? entry.slice(1) : entry),
    );
    if (entries) roles.push([name, entries] as const);
  }
  return {
    permission,
    permissions: [...permissions],
    values: [...values],
    ...(implies.length ? { implies: Object.fromEntries(implies) } : {}),
    ...(roles.length ? { roles: Object.fromEntries(roles) } : {}),
  };
}

export function wanted(catalog: Catalog, permission: string): Set<Permission> {
  const { patterns, parents } = indexOfCatalog(catalog);
  if (!permission || typeof permission !== "string") {
    refuse("ERR_AUTHZ_QUESTION_INVALID", { reason: "missing" }, "Supply one concrete permission.");
  }
  if (!isPermission(permission)) {
    if (isPattern(permission))
      refuse(
        "ERR_AUTHZ_QUESTION_INVALID",
        { reason: "wildcard" },
        "Ask about a concrete permission, not a wildcard.",
      );
    malformed("permission");
  }
  if (!patterns.has(permission)) unknownPermission(permission);
  const result = new Set([permission]);
  for (const current of result) {
    for (const parent of parents.get(current) ?? []) result.add(parent);
  }
  return result;
}

function candidates(catalog: Catalog, permissions: Set<Permission>): Set<string> {
  const { names } = indexOfCatalog(catalog);
  const result = new Set<string>();
  for (const current of permissions) {
    for (const pattern of matchingPatterns(current)) result.add(pattern);
    for (const name of names.get(current) ?? []) result.add(name);
  }
  return result;
}
