import {
  declarationMap,
  frozenLists,
  invalidDeclaration,
  lists,
  ordered,
  placeRules,
  strings,
} from "./_internal/declarations.ts";
import { type Role, prepareRoles } from "./_internal/roles.ts";
import { isPermission, matchingPatterns } from "./_internal/vocabulary.ts";
import type { CatalogData, Permission } from "./types.ts";

interface Index {
  patterns: Map<string, Permission[]>;
  parents: Map<Permission, Permission[]>;
  roles: Map<string, Role>;
  names: Map<Permission, string[]>;
}

const prepared: unique symbol = Symbol("unauth.catalog");

/** An immutable snapshot. JSON carries the declarations. Use `prepareCatalog` to rebuild its indexes. */
export interface Catalog extends CatalogData {
  readonly [prepared]: Index;
}

// Preparation deduplicates children and drops empty lists. A list that could be
// either empty or nonempty makes the set of parent keys unknown until runtime.
type ChildCounts<P extends Readonly<Record<string, readonly string[]>>> = {
  [K in keyof P]: P[K] extends readonly [] ? never : P[K]["length"];
}[keyof P];

type PlaceSnapshot<P> =
  P extends Readonly<Record<string, readonly string[]>>
    ? 0 extends ChildCounts<P>
      ? Readonly<Record<string, readonly string[]>>
      : { readonly [K in keyof P as P[K] extends readonly [] ? never : K]: readonly P[K][number][] }
    : P;

/**
 * Validate and prepare a catalog authored in code. Inline declarations retain the permitted
 * child levels for each parent. Application fields are ignored.
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for invalid declarations.
 */
export function defineCatalog<const T extends CatalogData>(
  data: T,
): Omit<Catalog, "places"> &
  (T extends { places: infer P }
    ? { readonly places: PlaceSnapshot<P> }
    : "places" extends keyof T
      ? Pick<Catalog, "places">
      : { readonly places?: never });
export function defineCatalog(data: CatalogData): Catalog {
  return prepare(data, true);
}

/**
 * Validate and prepare external declarations. An omitted permissions list declares none.
 * @throws `ERR_AUTHZ_CATALOG_INVALID` for invalid declarations.
 */
export function prepareCatalog(data: unknown): Catalog {
  return prepare(data, false);
}

export function hasPermission(catalog: Catalog, value: unknown): value is Permission {
  return (
    typeof value === "string" && isPermission(value) && indexOfCatalog(catalog).patterns.has(value)
  );
}

export function indexOfCatalog(catalog: Catalog): Index {
  if (!catalog?.[prepared]) invalidDeclaration("catalog", "shape");
  return catalog[prepared];
}

function prepare(input: unknown, authored: boolean): Catalog {
  const data = declarationMap(input, "catalog");
  const declared = Object.hasOwn(data, "permissions") ? data.permissions : undefined;
  const permissions: Permission[] = [];
  const patterns = new Map<string, Permission[]>();
  for (const permission of strings(
    declared === undefined && !authored ? [] : declared,
    "permissions",
  )) {
    if (!isPermission(permission)) invalidDeclaration("permissions", "syntax", permission);
    if (patterns.has(permission)) invalidDeclaration("permissions", "duplicate", permission);
    permissions.push(permission);
    for (const pattern of matchingPatterns(permission)) {
      const matches = patterns.get(pattern);
      if (matches) matches.push(permission);
      else patterns.set(pattern, [permission]);
    }
  }

  const graph = new Map<Permission, Permission[]>();
  const parents = new Map<Permission, Permission[]>();
  for (const [source, targets] of lists(
    Object.hasOwn(data, "implies") ? data.implies : undefined,
    "implies",
  )) {
    if (!isPermission(source)) invalidDeclaration("implies", "syntax", source);
    if (!patterns.has(source)) invalidDeclaration("implies", "unknown", source);
    const children: Permission[] = [];
    for (const target of targets) {
      if (!isPermission(target)) invalidDeclaration(`implies.${source}`, "syntax", target);
      if (!patterns.has(target)) invalidDeclaration(`implies.${source}`, "unknown", target);
      children.push(target);
      const incoming = parents.get(target);
      if (incoming) incoming.push(source);
      else parents.set(target, [source]);
    }
    if (children.length) graph.set(source, children);
  }
  ordered(graph, "implies");

  const definitions = lists(Object.hasOwn(data, "roles") ? data.roles : undefined, "roles");
  const { roles, names } = prepareRoles(definitions, patterns);
  const places = Object.hasOwn(data, "places") ? data.places : undefined;
  const catalog: Catalog = {
    permissions: Object.freeze(permissions),
    ...(graph.size ? { implies: frozenLists(graph) } : {}),
    ...(definitions.size ? { roles: frozenLists(definitions) } : {}),
    ...(places === undefined ? {} : { places: placeRules(places) }),
    [prepared]: { patterns, parents, roles, names },
  };
  // Spreading edited declarations must not carry the original indexes into a new catalog.
  Object.defineProperty(catalog, prepared, { enumerable: false });
  return Object.freeze(catalog);
}
